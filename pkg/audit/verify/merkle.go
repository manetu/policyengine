//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// maxAuditPathSteps bounds an inclusion path before any of its hashes is
// examined or hashed: a path of n steps proves a tree of up to 2^n leaves, so 64
// is a cheap bound beyond any real tree. The binding limit is the tree size
// itself (at most 2^62 leaves, so no valid path is longer than 62 steps), which
// the path shape check enforces.
const maxAuditPathSteps = 64

// PositionedLeafHash computes the notary's Merkle-tree leaf: the digest of a
// record's leaf hash bound to its tree position and its record id, so a deleted,
// substituted, re-ordered or re-labelled record fails the inclusion check even
// though its content hash is intact. The digest is taken over the fixed layout:
//
//	digest(alg, u32be(partition) || i64be(offset) || u64be(index) || i64be(notary_ts)
//	            || leaf_hash || u32be(len(id)) || id)
//
// id is the record's UTF-8 id (the AccessRecord metadata.id). The content hash has
// a fixed length per algorithm and the id is length-prefixed, so the encoding is
// unambiguous. This layout is format_version 2; format_version 1 evidence omitted
// the trailing id and is rejected by the envelope check, never hashed here.
//
// The layout is fixed binary (protobuf serialization is not deterministic).
func PositionedLeafHash(alg notaryv1.HashAlgorithm, partition uint32, offset int64, index uint64, notaryTs int64, leafHash []byte, id string) ([]byte, error) {
	if uint64(len(id)) > math.MaxUint32 {
		return nil, fmt.Errorf("record id is %d bytes, too long for the u32 length prefix", len(id))
	}
	buf := binary.BigEndian.AppendUint32(nil, partition)
	buf = binary.BigEndian.AppendUint64(buf, uint64(offset)) // #nosec G115 -- two's-complement bit pattern, as the spec's i64be
	buf = binary.BigEndian.AppendUint64(buf, index)
	buf = binary.BigEndian.AppendUint64(buf, uint64(notaryTs)) // #nosec G115 -- two's-complement bit pattern, as the spec's i64be
	buf = append(buf, leafHash...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(id))) // #nosec G115 -- bounded above
	buf = append(buf, id...)
	return auditcore.Digest(alg, buf)
}

// bundleAuditPath converts a proof's audit path into steps, bounding the length,
// requiring every hash to be digest-len(alg) bytes and every side to be
// LEFT or RIGHT.
func bundleAuditPath(alg notaryv1.HashAlgorithm, steps []*notaryv1.MerkleProof_Step) ([]auditcore.ProofStep, error) {
	if len(steps) > maxAuditPathSteps {
		return nil, fmt.Errorf("audit path has %d steps (limit %d)", len(steps), maxAuditPathSteps)
	}
	n, err := auditcore.DigestLen(alg)
	if err != nil {
		return nil, err
	}
	out := make([]auditcore.ProofStep, 0, len(steps))
	for _, s := range steps {
		if len(s.GetHash()) != n {
			return nil, fmt.Errorf("audit-path hash is %d bytes, want %d", len(s.GetHash()), n)
		}
		var side auditcore.Side
		switch s.GetSide() {
		case notaryv1.MerkleProof_Step_LEFT:
			side = auditcore.SideLeft
		case notaryv1.MerkleProof_Step_RIGHT:
			side = auditcore.SideRight
		default:
			return nil, fmt.Errorf("invalid audit-path side %s", s.GetSide())
		}
		out = append(out, auditcore.ProofStep{Hash: s.GetHash(), Side: side})
	}
	return out, nil
}

// checkMerkleInclusion verifies a bundled record's RFC 6962 inclusion proof
// against its signed root and returns "" on success, else why it failed.
//
// The tree's leaf is the positioned hash. Its partition and notary_ts come from
// the SIGNED root, its offset and index from the (unsigned) proof; the proof's
// own partition and notary_ts must agree with the root, and the offset must lie
// in the root's covered range. Soundness rests on the fold reproducing the signed
// root_hash: the position is hashed into the leaf, so a path for another
// position cannot reach it.
func checkMerkleInclusion(root *notaryv1.SignedRoot, rec *notaryv1.BundledRecord) string {
	alg := root.GetHashAlg()
	proof := rec.GetProof()
	if proof == nil {
		return "no merkle proof in bundle"
	}
	n, err := auditcore.DigestLen(alg)
	if err != nil {
		return err.Error()
	}
	if len(rec.GetLeafHash()) != n {
		return fmt.Sprintf("leaf_hash is %d bytes, want %d for %s", len(rec.GetLeafHash()), n, alg)
	}
	if proof.GetPartition() != root.GetPartition() {
		return fmt.Sprintf("proof partition %d disagrees with the signed root's partition %d", proof.GetPartition(), root.GetPartition())
	}
	if proof.GetNotaryTs() != root.GetNotaryTsTo() {
		return "proof notary_ts disagrees with the signed root's notary_ts_to"
	}
	if proof.GetOffset() < 0 || uint64(proof.GetOffset()) < root.GetFromSeq() || uint64(proof.GetOffset()) > root.GetToSeq() { // #nosec G115 -- sign checked first
		return fmt.Sprintf("proof offset %d lies outside the signed root's covered range [%d, %d]", proof.GetOffset(), root.GetFromSeq(), root.GetToSeq())
	}
	// tree_size is signed and leaf_index is bounded by it; the cap keeps both
	// within int64 and far above any real tree.
	if root.GetTreeSize() > 1<<62 {
		return "tree_size is implausibly large"
	}
	if root.GetTreeSize() == 0 || proof.GetLeafIndex() >= root.GetTreeSize() {
		return fmt.Sprintf("leaf_index %d is outside the signed tree of %d leaves", proof.GetLeafIndex(), root.GetTreeSize())
	}
	path, err := bundleAuditPath(alg, proof.GetAuditPath())
	if err != nil {
		return err.Error()
	}
	expected := auditcore.ExpectedAuditPathSides(int64(proof.GetLeafIndex()), int64(root.GetTreeSize())) // #nosec G115 -- bounded above
	if len(path) != len(expected) {
		return fmt.Sprintf("audit path has %d steps, want %d for leaf %d of %d", len(path), len(expected), proof.GetLeafIndex(), root.GetTreeSize())
	}
	for i, step := range path {
		if step.Side != expected[i] {
			return fmt.Sprintf("audit path step %d is on the wrong side for leaf %d of %d", i, proof.GetLeafIndex(), root.GetTreeSize())
		}
	}
	positioned, err := PositionedLeafHash(alg, root.GetPartition(), proof.GetOffset(), proof.GetLeafIndex(), root.GetNotaryTsTo(), rec.GetLeafHash(), rec.GetRecordId())
	if err != nil {
		return err.Error()
	}
	if !auditcore.VerifyInclusion(alg, root.GetRootHash(), positioned, path) {
		return "merkle inclusion proof does not reproduce the signed root hash"
	}
	return ""
}
