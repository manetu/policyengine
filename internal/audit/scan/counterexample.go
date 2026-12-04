//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"context"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// bundleSchemaMinor is the bundle schema_minor this package writes; the major is
// verify.SupportedSchemaMajor. A counter-example is an ordinary verification
// bundle, so it must declare a schema the offline verifier supports, or
// `mpe audit bundle verify` rejects it at the type and schema gate before any content
// is examined.
const bundleSchemaMinor = 0

// BuildCounterExampleBundle assembles a portable offline verification bundle
// (the .mpeb protobuf `mpe audit bundle verify` reads) pinpointing finding. root is the
// signed root the finding was discovered against; prevRoot, when non-nil, is
// root's predecessor, embedded as one more signed_roots entry so the verifier can
// re-check the chain link rather than trust root's own prev_root_hash claim.
// anchor is the anchor-tier proof material from AnchorClient.AnchorRef (nil
// omits it). records are the bundled records the counter-example embeds (see
// BuildCounterExampleRecords); with none, the bundle names the finding's record
// id in requested_ids, so the verifier reports the sealed record as missing --
// the correct, honest verdict for "a sealed record is genuinely absent", never a
// parse rejection or a false VERIFIED.
//
// A KindBatchDensity finding is bundled without records: the leaf list that
// failed to recompute is untrusted, so no record is embedded, and a proof for
// it would misrepresent untrustworthy data as evidence.
func BuildCounterExampleBundle(finding Finding, root EnumeratedRoot, prevRoot *EnumeratedRoot, anchor *notaryv1.AnchorRef, records []*notaryv1.BundledRecord) (*notaryv1.VerificationBundle, error) {
	if !finding.Kind.Pinpointable() {
		return nil, fmt.Errorf("scan: build-counter-example-bundle: finding kind %q has no (partition, offset, leaf_index, root_id) pinpoint to build a bundle from", finding.Kind)
	}
	if root.RootID != finding.RootID {
		return nil, fmt.Errorf("scan: build-counter-example-bundle: root %q does not match finding's root_id %q", root.RootID, finding.RootID)
	}
	bundle := &notaryv1.VerificationBundle{
		Type:        verify.BundleType,
		SchemaMajor: verify.SupportedSchemaMajor,
		SchemaMinor: bundleSchemaMinor,
		Records:     records,
		SignedRoots: map[string][]byte{root.RootID: root.Envelope},
		AnchorRefs:  map[string]*notaryv1.AnchorRefs{},
	}
	if anchor != nil {
		bundle.AnchorRefs[root.RootID] = &notaryv1.AnchorRefs{Refs: []*notaryv1.AnchorRef{anchor}}
	}
	if prevRoot != nil && root.Root.GetPrevRootId() == prevRoot.RootID {
		bundle.SignedRoots[prevRoot.RootID] = prevRoot.Envelope
	}
	// Name the record. requested_ids is declared and unsigned: the verifier
	// reports it as missing unless a verified bundled record carries that id.
	if finding.RecordID != "" {
		bundle.RequestedIds = []string{finding.RecordID}
	}
	return bundle, nil
}

// BuildCounterExampleRecords returns the bundled records a finding's
// counter-example embeds, each with its genuine Merkle inclusion proof. The
// scan retains neither leaves nor stored bytes, so both are re-fetched from the
// untrusted proxy; the tree rebuilt from the leaves is used only if it still
// reproduces the root's signed root_hash, and otherwise the counter-example
// degrades to a proof of absence:
//
//   - A KindRecordContent finding whose stored bytes decoded carries that one
//     record: its record_pb is the modified bytes and its leaf_hash the anchored
//     one, so the verifier re-derives the leaf-hash mismatch itself.
//   - A duplicate-id KindRecordExistence finding carries every divergent leaf.
//     Only one record is stored per id, so a leaf whose hash the stored bytes do
//     not reproduce is bundled without record_pb: its leaf hash and proof are
//     still evidence, and the verifier grades the unverifiable record TAMPERED.
//   - Every other finding returns nil: its counter-example is a proof of absence.
//
// The bytes are untrusted either way: `mpe audit bundle verify` re-derives the verdict.
func BuildCounterExampleRecords(ctx context.Context, notary *NotaryClient, finding Finding, root EnumeratedRoot) ([]*notaryv1.BundledRecord, error) {
	var wantIdx []int64
	switch {
	case finding.Kind == KindRecordContent && finding.ContentDecoded && finding.LeafIndex != nil:
		wantIdx = []int64{*finding.LeafIndex}
	case finding.Kind == KindRecordExistence && len(finding.DivergentLeaves) > 0:
		wantIdx = finding.DivergentLeaves
	default:
		return nil, nil
	}
	if finding.RecordID == "" {
		return nil, nil
	}
	pb, err := FetchStoredRecord(ctx, notary, finding.RecordID)
	if err != nil {
		return nil, err
	}
	if finding.Kind == KindRecordContent && pb == nil {
		return nil, nil // nothing decodable to embed: a proof of absent content
	}
	leaves, err := notary.Leaves(ctx, root.RootID)
	if err != nil {
		return nil, fmt.Errorf("re-fetching leaves of root %q: %w", root.RootID, err)
	}
	sorted, tree, err := buildLeafTree(root.Root, leaves)
	if err != nil {
		return nil, nil // the leaf list is not usable as evidence; degrade to absence
	}
	// The proxy is untrusted and answered once during the scan and again now:
	// only a leaf set that still reproduces the signed root may supply proofs.
	if got, rerr := auditcore.Root(tree); rerr != nil || !bytes.Equal(got, root.Root.GetRootHash()) {
		return nil, nil // changed since the scan; degrade to absence
	}
	alg := root.Root.GetHashAlg()
	var out []*notaryv1.BundledRecord
	for _, idx := range wantIdx {
		if idx < 0 || idx >= int64(len(sorted)) {
			continue
		}
		leaf := sorted[idx]
		leafHash, err := auditcore.B64URLDecode(leaf.LeafHashB64)
		if err != nil {
			continue
		}
		steps, err := auditcore.InclusionProof(tree, int(idx))
		if err != nil {
			continue
		}
		proof := &notaryv1.MerkleProof{
			LeafIndex: uint64(idx), // #nosec G115 -- bounds-checked above
			Partition: root.Root.GetPartition(), Offset: leaf.Seq, NotaryTs: root.Root.GetNotaryTsTo(),
		}
		for _, st := range steps {
			side := notaryv1.MerkleProof_Step_RIGHT
			if st.Side == auditcore.SideLeft {
				side = notaryv1.MerkleProof_Step_LEFT
			}
			proof.AuditPath = append(proof.AuditPath, &notaryv1.MerkleProof_Step{Hash: st.Hash, Side: side})
		}
		rec := &notaryv1.BundledRecord{
			RecordId: finding.RecordID, RootId: root.RootID, HashAlg: alg, LeafHash: leafHash, Proof: proof,
		}
		// Embed the stored bytes with the leaf they belong to: for a content
		// mismatch that is the one finding leaf (they intentionally do not hash to
		// it); for a duplicate id, the leaf whose hash they reproduce.
		if pb != nil && (finding.Kind == KindRecordContent || hashesTo(alg, pb, leafHash)) {
			rec.RecordPb = pb
		}
		out = append(out, rec)
	}
	return out, nil
}

// EncodeCounterExampleBundle serializes bundle (deterministically) to the .mpeb
// form written to a counter-example file.
func EncodeCounterExampleBundle(bundle *notaryv1.VerificationBundle) ([]byte, error) {
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("scan: encode-counter-example-bundle: %w", err)
	}
	return data, nil
}

// hashesTo reports whether pb hashes to want under alg. An unsupported alg never
// matches.
func hashesTo(alg notaryv1.HashAlgorithm, pb, want []byte) bool {
	got, err := auditcore.Digest(alg, pb)
	return err == nil && bytes.Equal(got, want)
}
