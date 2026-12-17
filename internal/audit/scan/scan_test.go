//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func setupClean(t *testing.T) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	return setupCleanAlg(t, notaryv1.HashAlgorithm_SHA_384)
}

// setupCleanAlg is setupClean for a notary hashing with alg.
func setupCleanAlg(t *testing.T, alg notaryv1.HashAlgorithm) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	return setupCleanLabeledAlg(t, alg, nil)
}

// setupCleanLabeledAlg is setupCleanAlg where the first batch seals the leaves in
// labels (leaf index -> id) under those ids; see buildBatchLabeled.
func setupCleanLabeledAlg(t *testing.T, alg notaryv1.HashAlgorithm, labels map[int]string) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	kp := genTestKeyPairAlg(t, alg)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	b1 := buildBatchLabeled(t, kp, 0, 1, 0, 3, 1000, "", nil, labels)
	rootHash1 := b1.root.hash()
	b2 := buildBatch(t, kp, 0, 1, 3, 2, 2000, "root-0", rootHash1)

	anchor.windows[0] = []EnumeratedRoot{
		rootAs("root-0", b1.root),
		rootAs("root-1", b2.root),
	}
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 4}

	ns.leaves["root-0"] = b1.leaves
	ns.leaves["root-1"] = b2.leaves

	return kp, anchor, ns
}

func TestScanCleanWindowNoFindings(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	result, err := Scan(context.Background(), Config{
		Partitions:   []int{0},
		FromTS:       0,
		ToTS:         10000,
		Anchor:       anchor,
		Notary:       ns.client(),
		NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode)
	assert.Empty(t, result.Findings)
	assert.Equal(t, 2, result.RootsWalked)
	assert.Equal(t, 5, result.LeavesCensused)
}

func TestScanBadRootSignatureIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Tamper the second root's signature.
	anchor.windows[0][1] = withEnvelope(anchor.windows[0][1], func(e *notaryv1.SignedEnvelope) { e.Signatures[0].Sig[0] ^= 0xff })

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	require.NotEmpty(t, nonHead(result.Findings))
	assert.Equal(t, KindRootSignature, nonHead(result.Findings)[0].Kind)
}

// TestScanContiguityOverlapIsFinding: a root that starts at or before its
// predecessor's last offset is still a contiguity finding (a regression or
// overlap cannot be explained by non-leaf offsets).
func TestScanContiguityOverlapIsFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil) // covers 0..2
	rootHash1 := b1.root.hash()
	b2 := buildBatch(t, kp, 0, 1, 2, 2, 2000, "root-0", rootHash1) // starts at 2 == predecessor's to_seq
	anchor.windows[0] = []EnumeratedRoot{rootAs("root-0", b1.root), rootAs("root-1", b2.root)}
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 3}
	ns.leaves["root-0"] = b1.leaves
	ns.leaves["root-1"] = b2.leaves

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	// The overlapping roots share a record id with differing leaf hashes, so
	// the single-hash fake necessarily trips record-existence too; only the
	// contiguity findings are under test here.
	var contig []Finding
	for _, f := range result.Findings {
		if f.Kind == "contiguity" {
			contig = append(contig, f)
		}
	}
	require.Len(t, contig, 1)
	assert.Contains(t, contig[0].Detail, "overlap")
}

// TestScanForwardOffsetGapIsInformational: offsets with no leaf at a root
// boundary (e.g. transaction markers, to_seq=2 then from_seq=5) are
// expected on a healthy deployment -- counted, never a finding.
func TestScanForwardOffsetGapIsInformational(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil) // covers 0..2
	rootHash1 := b1.root.hash()
	b2 := buildBatch(t, kp, 0, 1, 5, 2, 2000, "root-0", rootHash1) // covers 5..6 (offsets 3,4 carry no leaf)
	anchor.windows[0] = []EnumeratedRoot{rootAs("root-0", b1.root), rootAs("root-1", b2.root)}
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 6}
	ns.leaves["root-0"] = b1.leaves
	ns.leaves["root-1"] = b2.leaves

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode)
	assert.Empty(t, result.Findings)
	assert.Equal(t, int64(2), result.NonLeafOffsets)
	require.Len(t, result.Partitions, 1)
	assert.Equal(t, int64(2), result.Partitions[0].NonLeafOffsets)
}

// TestScanInteriorNonLeafOffsetsAreCounted: a root whose covered_range spans
// more offsets than it has leaves (tree_size < span) is informational too.
func TestScanInteriorNonLeafOffsetsAreCounted(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	// Leaves at offsets 0,1,4: range 0..4 (span 5), tree_size 3.
	seqs := []int64{0, 1, 4}
	leafHashes := make([][]byte, len(seqs))
	leaves := make([]LeafRow, len(seqs))
	for i, seq := range seqs {
		content := kp.digest(recordPBFor(idFor(0, seq)))
		lh, err := verify.PositionedLeafHash(kp.alg, 0, seq, uint64(i), 1000, content, idFor(0, seq))
		require.NoError(t, err)
		leafHashes[i] = lh
		leaves[i] = LeafRow{ID: idFor(0, seq), Seq: seq, LeafIndex: int64(i), LeafHashB64: auditcore.B64URLEncode(content)}
	}
	rootBytes, err := auditcore.Root(auditcore.BuildTree(kp.alg, leafHashes))
	require.NoError(t, err)
	root := buildSignedRoot(t, kp, rootBytes, 0, 1, len(seqs), 0, 4, 1000, "", nil)
	anchor.windows[0] = []EnumeratedRoot{rootAs("root-0", root)}
	anchor.heads[0] = &AnchorPointer{RootID: "root-0", ToSeq: 4}
	ns.leaves["root-0"] = leaves

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.Equal(t, int64(2), result.NonLeafOffsets)
}

// TestScanHeadBehindTailIsNotAFinding: a head pointer that lags behind the
// last enumerated root (anchors written before the pointer advanced through
// heartbeats) is not tail truncation.
func TestScanHeadBehindTailIsNotAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.heads[0] = &AnchorPointer{RootID: "root-0", ToSeq: 2, NotaryTsTo: 1000}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.Empty(t, result.Findings)
}

// A clean SHA-256 chain verifies exactly as a SHA-384 one: nothing in the scan
// assumes a digest length.
func TestScanCleanSHA256Chain(t *testing.T) {
	kp, anchor, ns := setupCleanAlg(t, notaryv1.HashAlgorithm_SHA_256)
	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.Equal(t, 2, result.RootsWalked)
	assert.Equal(t, 5, result.LeavesCensused)
	assert.Equal(t, 5, result.RecordsContentVerified)
	assert.Len(t, anchor.windows[0][0].Root.GetRootHash(), 32)
}

func TestScanCleanSHA384Chain(t *testing.T) {
	kp, anchor, ns := setupCleanAlg(t, notaryv1.HashAlgorithm_SHA_384)
	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.Equal(t, 5, result.RecordsContentVerified)
	assert.Len(t, anchor.windows[0][0].Root.GetRootHash(), 48)
}

// The anchor stores the signed envelope verbatim, so a clean scan needs no
// request to the audited system for signatures: the fake notary has no
// signature route at all (it serves only /leaves and /record-existence), and
// the scan still passes.
func TestScanVerifiesSignatureFromAnchoredEnvelopeWithoutProxyCall(t *testing.T) {
	kp, anchor, ns := setupClean(t)

	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	for _, r := range anchor.windows[0] {
		ve, err := verify.VerifyEnvelope(kp.ring, r.Envelope, verify.RootPayloadType)
		require.NoError(t, err)
		assert.Equal(t, kp.keyID(), ve.KeyID)
	}
}

func TestScanKeyringAcceptsRootsSignedUnderPinnedKeyID(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	result := scanClean(t, ns, kp, anchor, func(c *Config) { c.NotaryPubKey = mustRing(t, kp.pub) })
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
}

func TestScanKeyringAcceptsRotationKeyring(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	other, _, _ := setupClean(t)
	ring, err := verify.NewKeyring(other.pub, kp.pub)
	require.NoError(t, err)

	result := scanClean(t, ns, kp, anchor, func(c *Config) { c.NotaryPubKey = ring })
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
}

// A signature relabelled with another key id is found before any math: the id
// selects the key, and an unpinned id selects none.
func TestScanKeyringFlagsRelabelledSignatureKeyID(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0][1] = withEnvelope(anchor.windows[0][1], func(e *notaryv1.SignedEnvelope) { e.Signatures[0].KeyId = "deadbeefdeadbeef" })

	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, nonHead(result.Findings), 1)
	assert.Equal(t, KindRootSignature, nonHead(result.Findings)[0].Kind)
	assert.Equal(t, "root-1", nonHead(result.Findings)[0].RootID)
	assert.Contains(t, nonHead(result.Findings)[0].Detail, "unpinned-key-id")
	assert.Contains(t, nonHead(result.Findings)[0].Detail, "deadbeefdeadbeef")
}

// The payload binds its own key id: a validly signed root whose payload names
// another key than the envelope's signature is rejected (verifier rule 4).
func TestScanPayloadKeyIDMustEqualTheEnvelopeKeyID(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0][1] = resigned(kp, anchor.windows[0][1], func(r *notaryv1.SignedRoot) { r.KeyId = "deadbeefdeadbeef" })

	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	rs := findingsOfKind(result, KindRootSignature)
	require.Len(t, rs, 1, "%+v", result.Findings)
	assert.Contains(t, rs[0].Detail, "key-id-mismatch")
}

func TestScanKeyringRejectsRootsWhenOnlyAnotherKeyIsPinned(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	other, _, _ := setupClean(t)

	result := scanClean(t, ns, kp, anchor, func(c *Config) { c.NotaryPubKey = other.ring })
	assert.Equal(t, 2, result.ExitCode)
	for _, f := range nonHead(result.Findings) {
		assert.Equal(t, KindRootSignature, f.Kind)
		assert.Contains(t, f.Detail, "unpinned-key-id")
	}
	assert.NotEmpty(t, nonHead(result.Findings))
}

func TestScanAnchoredRootWithoutSignatureIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0][1] = withEnvelope(anchor.windows[0][1], func(e *notaryv1.SignedEnvelope) { e.Signatures = nil })

	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, nonHead(result.Findings), 1)
	assert.Equal(t, KindRootSignature, nonHead(result.Findings)[0].Kind)
	assert.Equal(t, "root-1", nonHead(result.Findings)[0].RootID)
	assert.Contains(t, nonHead(result.Findings)[0].Detail, "signature-count")
}

func TestScanAnchoredRootWithoutKeyIDIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0][0] = withEnvelope(anchor.windows[0][0], func(e *notaryv1.SignedEnvelope) { e.Signatures[0].KeyId = "" })

	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "root-0", result.Findings[0].RootID)
	assert.Contains(t, result.Findings[0].Detail, "unpinned-key-id")
}

func TestScanSwappedAnchoredSignatureIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// root-0's genuine signature anchored under root-1: it does not verify.
	var env notaryv1.SignedEnvelope
	require.NoError(t, proto.Unmarshal(anchor.windows[0][0].Envelope, &env))
	other := env.Signatures[0].Sig
	anchor.windows[0][1] = withEnvelope(anchor.windows[0][1], func(e *notaryv1.SignedEnvelope) { e.Signatures[0].Sig = other })

	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, nonHead(result.Findings), 1)
	assert.Equal(t, KindRootSignature, nonHead(result.Findings)[0].Kind)
	assert.Contains(t, nonHead(result.Findings)[0].Detail, "bad-signature")
}

// A validly signed root the verifier cannot interpret is a finding, not an
// accepted root: an unspecified or unsupported hash_alg, an unknown
// format_version, a payload that is not a root, an unspecified signature alg.
func TestScanRootsFailingTheEnvelopeRulesAreRootSignatureFindings(t *testing.T) {
	signRaw := func(kp testKeyPair, root EnumeratedRoot, mutate func(*notaryv1.SignedRoot)) EnumeratedRoot {
		r := proto.Clone(root.Root).(*notaryv1.SignedRoot)
		mutate(r)
		out := root
		out.Envelope = kp.n.Envelope(verify.RootPayloadType, mustMarshal(r))
		out.Root = r
		return out
	}
	cases := map[string]struct {
		build func(kp testKeyPair, root EnumeratedRoot) EnumeratedRoot
		want  string
	}{
		"unspecified hash_alg": {func(kp testKeyPair, r EnumeratedRoot) EnumeratedRoot {
			return signRaw(kp, r, func(x *notaryv1.SignedRoot) { x.HashAlg = notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED })
		}, "unsupported-hash-alg"},
		"unknown hash_alg": {func(kp testKeyPair, r EnumeratedRoot) EnumeratedRoot {
			return signRaw(kp, r, func(x *notaryv1.SignedRoot) { x.HashAlg = 99 })
		}, "unsupported-hash-alg"},
		"unknown format_version": {func(kp testKeyPair, r EnumeratedRoot) EnumeratedRoot {
			return signRaw(kp, r, func(x *notaryv1.SignedRoot) { x.FormatVersion = 3 })
		}, "unknown-format-version"},
		"payload is a head, not a root": {func(kp testKeyPair, r EnumeratedRoot) EnumeratedRoot {
			r.Envelope = kp.signHeadRaw(kp.headProto(0, AnchorPointer{RootID: "x", ToSeq: 1, NotaryTsTo: 5}))
			return r
		}, "unknown-payload-type"},
		"unspecified signature alg": {func(kp testKeyPair, r EnumeratedRoot) EnumeratedRoot {
			return withEnvelope(r, func(e *notaryv1.SignedEnvelope) {
				e.Signatures[0].Alg = notaryv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
			})
		}, "unspecified-enum"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			kp, anchor, ns := setupClean(t)
			anchor.windows[0][1] = tc.build(kp, anchor.windows[0][1])
			result := scanClean(t, ns, kp, anchor, nil)
			assert.Equal(t, 2, result.ExitCode)
			rs := findingsOfKind(result, KindRootSignature)
			require.NotEmpty(t, rs, "%+v", result.Findings)
			assert.Equal(t, "root-1", rs[0].RootID)
			assert.Contains(t, rs[0].Detail, tc.want)
		})
	}
}

// The signed root_id must be the id the anchor lists the root under, so a root
// cannot be replayed under another id.
func TestScanSignedRootIDMustMatchTheListingID(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0][1].RootID = "root-elsewhere"
	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	var hit bool
	for _, f := range findingsOfKind(result, KindListingMismatch) {
		hit = hit || strings.Contains(f.Detail, "signed root_id")
	}
	assert.True(t, hit, "%+v", result.Findings)
}

// A signed root whose digests are not the size its hash_alg requires is
// rejected: the size comes from the signed algorithm, never from a constant.
func TestScanRootHashOfTheWrongSizeIsAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t) // SHA-384
	anchor.windows[0][0] = resigned(kp, anchor.windows[0][0], func(r *notaryv1.SignedRoot) { r.RootHash = r.RootHash[:32] })
	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	var hit bool
	for _, f := range findingsOfKind(result, KindListingMismatch) {
		hit = hit || strings.Contains(f.Detail, "root_hash is 32 bytes, want 48")
	}
	assert.True(t, hit, "%+v", result.Findings)
}

// Hash algorithms are never mixed within a chain: a root signed under a
// different hash_alg than its predecessor is a chain finding.
func TestScanHashAlgMixingWithinAChainIsAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0][1] = resigned(kp, anchor.windows[0][1], func(r *notaryv1.SignedRoot) { r.HashAlg = notaryv1.HashAlgorithm_SHA_256 })
	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	var hit bool
	for _, f := range findingsOfKind(result, KindChain) {
		hit = hit || (f.RootID == "root-1" && strings.Contains(f.Detail, "hash_alg changes within the chain"))
	}
	assert.True(t, hit, "%+v", result.Findings)
}

// The same rule across the roots a scan covers: partitions signed under
// different algorithms are a finding, though each chain is consistent.
func TestScanHashAlgMixingAcrossPartitionsIsAFinding(t *testing.T) {
	kp0 := genTestKeyPairAlg(t, notaryv1.HashAlgorithm_SHA_384)
	kp1 := genTestKeyPairAlg(t, notaryv1.HashAlgorithm_SHA_256)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	b0 := buildBatch(t, kp0, 0, 2, 0, 3, 1000, "", nil)
	b1 := buildBatch(t, kp1, 1, 2, 0, 3, 1000, "", nil)
	anchor.windows[0] = []EnumeratedRoot{rootAs("p0-root", b0.root)}
	anchor.windows[1] = []EnumeratedRoot{rootAs("p1-root", b1.root)}
	anchor.heads[0] = &AnchorPointer{RootID: "p0-root", ToSeq: 2}
	anchor.heads[1] = &AnchorPointer{RootID: "p1-root", ToSeq: 2}
	ns.leaves["p0-root"], ns.leaves["p1-root"] = b0.leaves, b1.leaves
	ring, err := verify.NewKeyring(kp0.pub, kp1.pub)
	require.NoError(t, err)

	result := scanClean(t, ns, kp0, anchor, func(c *Config) { c.Partitions = []int{0, 1}; c.NotaryPubKey = ring })
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "%+v", result.Findings)
	f := result.Findings[0]
	assert.Equal(t, KindChain, f.Kind)
	assert.Equal(t, 1, f.Partition)
	assert.Contains(t, f.Detail, "mixing hash algorithms is rejected")

	// Control: both partitions under one algorithm scan clean.
	kp1b := genTestKeyPairAlg(t, notaryv1.HashAlgorithm_SHA_384)
	b1b := buildBatch(t, kp1b, 1, 2, 0, 3, 1000, "", nil)
	anchor.windows[1] = []EnumeratedRoot{rootAs("p1-root", b1b.root)}
	anchor.heads[1] = &AnchorPointer{RootID: "p1-root", ToSeq: 2}
	ns.leaves["p1-root"] = b1b.leaves
	ring, err = verify.NewKeyring(kp0.pub, kp1b.pub)
	require.NoError(t, err)
	result = scanClean(t, ns, kp0, anchor, func(c *Config) { c.Partitions = []int{0, 1}; c.NotaryPubKey = ring })
	assert.Equal(t, 0, result.ExitCode, "%+v", result.Findings)
}

func TestScanTailTruncationIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Anchor-head claims a later to_seq than what was enumerated -- roots withheld.
	anchor.heads[0] = &AnchorPointer{RootID: "root-2", ToSeq: 99}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	found := false
	for _, f := range result.Findings {
		if f.Kind == "tail-truncation" {
			found = true
		}
	}
	assert.True(t, found, "expected a tail-truncation finding, got %+v", result.Findings)
}

// TestScanInteriorRootGapIsLocalizedFinding builds a 4-root chain
// (root-0..root-3) and then removes the interior root-1 from the fake
// anchor's enumerated window -- an actual element removal, not a
// covered_range/field mutation like the other gap-flavored tests above. This
// is the shape a corrupted/omitted discovery-index row would produce in
// production (see the immudb chain-walk tests for the bookkeeping-gap case).
//
// scan.go's chain/contiguity walk only ever compares the current root to
// prev -- the previously ENUMERATED root, not the previous notary_ts-adjacent
// one -- so when root-1 goes missing, root-2 (the root immediately after the
// gap) is compared against root-0 and must localize the seam there, while
// root-0 (before the gap) and root-3 (safely past the seam, correctly
// chained to root-2) must both stay clean.
func TestScanInteriorRootGapIsLocalizedFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	b0 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil)
	rootHash0 := b0.root.hash()
	b1 := buildBatch(t, kp, 0, 1, 3, 2, 2000, "root-0", rootHash0)
	rootHash1 := b1.root.hash()
	b2 := buildBatch(t, kp, 0, 1, 5, 2, 3000, "root-1", rootHash1)
	rootHash2 := b2.root.hash()
	b3 := buildBatch(t, kp, 0, 1, 7, 2, 4000, "root-2", rootHash2)

	// root-1 is deliberately omitted -- an interior element removal, not a
	// field mutation on a root that's still present.
	anchor.windows[0] = []EnumeratedRoot{
		rootAs("root-0", b0.root),
		rootAs("root-2", b2.root),
		rootAs("root-3", b3.root),
	}
	anchor.heads[0] = &AnchorPointer{RootID: "root-3", ToSeq: 8}

	ns.leaves["root-0"] = b0.leaves
	ns.leaves["root-2"] = b2.leaves
	ns.leaves["root-3"] = b3.leaves

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	assert.Equal(t, 3, result.RootsWalked, "root-1 was never enumerated -- only 3 roots walked")

	// A removed root is detected by the prev_root_hash chain, not by offset
	// arithmetic: the forward offset jump over root-1 (to_seq 2 -> from_seq 5)
	// is informational non-leaf offsets, never a contiguity finding. So
	// exactly one finding is expected, a chain finding localized to root-2 --
	// the root immediately after the seam. A regression that swallows the
	// seam finding, or that lets it cascade past root-2 onto root-3, would
	// change this count or this localization.
	require.Len(t, result.Findings, 1, "expected exactly a chain finding localized to the seam, got %+v", result.Findings)
	f := result.Findings[0]
	assert.Equal(t, KindChain, f.Kind)
	assert.Equal(t, "root-2", f.RootID,
		"the gap must localize to the root immediately after the seam, got %+v", f)
	assert.Equal(t, 0, f.Partition)
	assert.Equal(t, int64(2), result.NonLeafOffsets, "offsets 3,4 are counted as informational")
}

// setupTwoPartitions builds partition 0's batch chain with partition_count=2
// signed in from the start (mutating partition_count after signing would
// itself invalidate the signature, which is not what these tests are
// about), leaving partition 1 for the caller to populate (or not).
func setupTwoPartitions(t *testing.T) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	b1 := buildBatch(t, kp, 0, 2, 0, 3, 1000, "", nil)
	rootHash1 := b1.root.hash()
	b2 := buildBatch(t, kp, 0, 2, 3, 2, 2000, "root-0", rootHash1)

	anchor.windows[0] = []EnumeratedRoot{
		rootAs("root-0", b1.root),
		rootAs("root-1", b2.root),
	}
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 4}
	ns.leaves["root-0"] = b1.leaves
	ns.leaves["root-1"] = b2.leaves

	return kp, anchor, ns
}

func TestScanClosedHistoricalWindowWithLaterHeadIsNotTailTruncation(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// The partition kept sealing roots after this window's ToTS=10000 --
	// the anchor-head is a LATER root OUTSIDE the scanned window, not a
	// withheld one. ToSeq alone could not tell this apart from a genuine
	// tail-truncation; the head's notary_ts_to does.
	anchor.setChainedHead(t, kp, 0, &AnchorPointer{RootID: "root-99", ToSeq: 99, NotaryTsTo: 50000}, "root-1", lastRootHash(anchor, 0))

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode)
	for _, f := range result.Findings {
		assert.NotEqual(t, KindTailTruncation, f.Kind,
			"a head outside the scanned window must not be flagged as tail-truncation")
	}
	require.Len(t, result.Partitions, 1)
	assert.True(t, result.Partitions[0].HeadOutsideWindow,
		"partition summary should note the head fell outside the scanned window")
}

func TestScanHeadInsideWindowStillCatchesTailTruncation(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// The head's own notary_ts_to (5000) IS inside [0, 10000) -- the tail
	// check must still be verdict-bearing here and catch the withheld roots,
	// distinguishing this from the "outside the window" case above.
	anchor.setSignedHead(t, kp, 0, &AnchorPointer{RootID: "root-99", ToSeq: 99, NotaryTsTo: 5000})

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	found := false
	for _, f := range result.Findings {
		if f.Kind == "tail-truncation" {
			found = true
		}
	}
	assert.True(t, found, "expected a tail-truncation finding, got %+v", result.Findings)
	require.Len(t, result.Partitions, 1)
	assert.False(t, result.Partitions[0].HeadOutsideWindow)
}

func TestScanIdlePartitionIsNotAFinding(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	// Partition 1 has a head whose own notary_ts_to (100) falls BEFORE this
	// scan's FromTS (500) -- genuinely idle since before the window opened,
	// not a drop. (Distinct from a head whose notary_ts_to falls INSIDE the
	// window with zero roots enumerated, which is a whole-window wipe -- see
	// TestScanWholeWindowWipeWithHeadInsideWindowIsFinding below.)
	anchor.setSignedHead(t, kp, 1, &AnchorPointer{RootID: "root-idle", ToSeq: 0, NotaryTsTo: 100})

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 500, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode)
	for _, ps := range result.Partitions {
		if ps.Partition == 1 {
			assert.True(t, ps.Idle)
		}
	}
}

// TestScanIdlePartitionWithHeadAfterWindowIsNotAFinding is the symmetric
// case: a head that outlived this window (sealed after ToTS closed) is
// still idle *within* this window, not a drop -- the other side of the
// window boundary from TestScanIdlePartitionIsNotAFinding above.
func TestScanIdlePartitionWithHeadAfterWindowIsNotAFinding(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	anchor.setSignedHead(t, kp, 1, &AnchorPointer{RootID: "root-later", ToSeq: 9, NotaryTsTo: 50000})

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 500, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode)
	for _, ps := range result.Partitions {
		if ps.Partition == 1 {
			assert.True(t, ps.Idle)
		}
	}
}

// TestScanWholeWindowWipeWithHeadInsideWindowIsFinding is the direct
// regression for the "idle vs. whole-window wipe" gap: partition 1's own
// anchor-head reports notary_ts_to=5000, squarely inside this scan's
// [500, 10000) window -- proving a root WAS anchored here -- yet zero roots
// are enumerated for it. Before this fix, step 6 treated any non-nil head as
// sufficient for "idle" regardless of where its timestamp fell, so this
// exact scenario (every root inside the window silently wiped from the
// anchor, while the stale head pointer was left untouched) produced no
// finding and a clean exit code.
func TestScanWholeWindowWipeWithHeadInsideWindowIsFinding(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	anchor.setSignedHead(t, kp, 1, &AnchorPointer{RootID: "root-wiped", ToSeq: 7, NotaryTsTo: 5000})

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 500, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	found := false
	for _, f := range result.Findings {
		if f.Kind == "partition-coverage" && f.Partition == 1 {
			found = true
			assert.Contains(t, f.Detail, "whole-window wipe")
		}
	}
	assert.True(t, found, "expected a partition-coverage finding for partition 1's whole-window wipe, got %+v", result.Findings)
	for _, ps := range result.Partitions {
		if ps.Partition == 1 {
			// A partition with a partition-coverage finding is not idle.
			assert.False(t, ps.Idle)
		}
	}
}

func TestScanWholePartitionDropIsFinding(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	// Partition 1: no head, no roots -- a whole-partition drop.

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	found := false
	for _, f := range result.Findings {
		if f.Kind == "partition-coverage" && f.Partition == 1 {
			found = true
		}
	}
	assert.True(t, found, "expected a partition-coverage finding for partition 1, got %+v", result.Findings)
}

func TestScanBatchDensityMismatchIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Delete a leaf from the notary's leaf list only (root-0's leaf set): an
	// interior leaf deleted from the list, which the Merkle recompute must catch.
	ns.leaves["root-0"] = ns.leaves["root-0"][:len(ns.leaves["root-0"])-1]

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	var f *Finding
	for i := range result.Findings {
		if result.Findings[i].Kind == "batch-density" {
			f = &result.Findings[i]
		}
	}
	require.NotNil(t, f, "expected a batch-density finding, got %+v", result.Findings)
	assert.Equal(t, "root-0", f.RootID)
}

func TestScanRecordExistenceMissingIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	missingID := ns.leaves["root-0"][1].ID
	authAbsent := false
	ns.existence[missingID] = RecordExistenceRow{ID: missingID, Found: false, AuthorizedAbsent: &authAbsent}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	var f *Finding
	for i := range result.Findings {
		if result.Findings[i].Kind == "record-existence" {
			f = &result.Findings[i]
		}
	}
	require.NotNil(t, f, "expected a record-existence finding, got %+v", result.Findings)
	assert.Equal(t, missingID, f.RecordID)
	require.NotNil(t, f.Offset)
	require.NotNil(t, f.LeafIndex)
	assert.Equal(t, int64(1), *f.LeafIndex)
}

// withRootRetention re-signs the anchored root at index i with the given
// retention (a signed field, so the signature must be recomputed), as
// the notary would have signed it.
func withRootRetention(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, i int, policy map[string]interface{}) {
	t.Helper()
	anchor.windows[0][i] = resigned(kp, anchor.windows[0][i], func(r *notaryv1.SignedRoot) { r.Retention = retentionOf(policy) })
}

func TestScanProxyClaimOfAuthorizedAbsenceIsIgnored(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	missingID := ns.leaves["root-0"][1].ID
	// The proxy (the audited system) claims the absence is retention-expected, but
	// the anchored root is retain-all, so the record must still be present.
	authAbsent := true
	ns.existence[missingID] = RecordExistenceRow{ID: missingID, Found: false, AuthorizedAbsent: &authAbsent}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "findings: %+v", result.Findings)
	assert.Equal(t, KindRecordExistence, result.Findings[0].Kind)
	assert.Equal(t, missingID, result.Findings[0].RecordID)
	assert.Contains(t, result.Findings[0].Detail, "still inside the retention window")
}

func TestScanProxyClaimIsIgnoredWhileRetentionStillRunning(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// relative P1D, but "now" is only an hour past the root: still inside.
	withRootRetention(t, kp, anchor, 0, map[string]interface{}{"mode": "relative", "P": "P1D"})
	missingID := ns.leaves["root-0"][1].ID
	authAbsent := true
	ns.existence[missingID] = RecordExistenceRow{ID: missingID, Found: false, AuthorizedAbsent: &authAbsent}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		TrustedNowMs: 1000 + 60*60*1000,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "findings: %+v", result.Findings)
	assert.Equal(t, KindRecordExistence, result.Findings[0].Kind)
}

func TestScanAbsenceAfterRetentionFloorIsAuthorizedEvenIfProxyDisagrees(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	withRootRetention(t, kp, anchor, 0, map[string]interface{}{"mode": "relative", "P": "P1D"})
	missingID := ns.leaves["root-0"][1].ID
	// The proxy says "not authorized" (false) and, for another record, gives no
	// answer at all (nil); the verifier's own floor says both are expired.
	notAuth := false
	otherID := ns.leaves["root-0"][2].ID
	ns.existence[missingID] = RecordExistenceRow{ID: missingID, Found: false, AuthorizedAbsent: &notAuth}
	ns.existence[otherID] = RecordExistenceRow{ID: otherID, Found: false, AuthorizedAbsent: nil}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		TrustedNowMs: 10_000_000_000, // far past root-0's notary_ts_to + P1D
		MaxHeadAge:   NoHeadAgeLimit, // the fixture head is as old as the clock is far
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.Empty(t, result.Findings)
}

func TestScanTrustedNowDecidesWhetherAbsenceIsAuthorized(t *testing.T) {
	run := func(nowMs int64) Result {
		kp, anchor, ns := setupClean(t)
		withRootRetention(t, kp, anchor, 0, map[string]interface{}{"mode": "relative", "P": "P1D"})
		id := ns.leaves["root-0"][1].ID
		ns.existence[id] = RecordExistenceRow{ID: id, Found: false}
		result, err := Scan(context.Background(), Config{
			Partitions: []int{0}, FromTS: 0, ToTS: 10000,
			Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
			TrustedNowMs: nowMs,
			MaxHeadAge:   NoHeadAgeLimit,
		})
		require.NoError(t, err)
		return result
	}
	assert.Equal(t, 2, run(1000+1000).ExitCode, "just after the root: inside retention, absence is a finding")
	assert.Equal(t, 0, run(10_000_000_000).ExitCode, "long after the floor: absence is authorized")
}

func TestScanUnparseableRetentionPolicyFailsClosed(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	withRootRetention(t, kp, anchor, 0, map[string]interface{}{"mode": "nonsense"})
	missingID := ns.leaves["root-0"][1].ID
	// Even a proxy that claims the absence is authorized cannot rescue it.
	authAbsent := true
	ns.existence[missingID] = RecordExistenceRow{ID: missingID, Found: false, AuthorizedAbsent: &authAbsent}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		TrustedNowMs: 10_000_000_000,
		MaxHeadAge:   NoHeadAgeLimit,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "findings: %+v", result.Findings)
	assert.Equal(t, KindRecordExistence, result.Findings[0].Kind)
	assert.Contains(t, result.Findings[0].Detail, "could not be determined")
	assert.Contains(t, result.Findings[0].Detail, "fails closed")
}

func TestScanEnumerateErrorAborts(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.enumerateErr[0] = assert.AnError

	_, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	assert.Error(t, err, "an anchor infrastructure failure must abort the scan, never silently read as a clean/empty window")
}

// A withheld tail heartbeat: the head names a heartbeat (equal to_seq, later
// notary_ts_to) that enumeration no longer returns.
func TestScanWithheldTailHeartbeatIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.setSignedHead(t, kp, 0, &AnchorPointer{RootID: "hb-1", ToSeq: 4, NotaryTsTo: 5000})

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, KindTailTruncation, result.Findings[0].Kind)
}

// Lag: last enumerated root is newer than the head (equal to_seq) -> no finding.
func TestScanTailNewerThanHeadSameSeqIsNotAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.setSignedHead(t, kp, 0, &AnchorPointer{RootID: "hb-old", ToSeq: 4, NotaryTsTo: 1000})

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.Empty(t, result.Findings)
}

func TestScanTotalWindowWipeSinglePartitionIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0] = nil
	anchor.setSignedHead(t, kp, 0, &AnchorPointer{RootID: "root-1", ToSeq: 4, NotaryTsTo: 5000})

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, KindPartitionCoverage, result.Findings[0].Kind)
	assert.Contains(t, result.Findings[0].Detail, "whole-window wipe")
}

// A requested partition beyond the count partition 0's verified head attests
// has never anchored: a note, not tampering (a mistyped partition number).
func TestScanNeverAnchoredPartitionBeyondAttestedCountIsNote(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t) // partition 0 attests a count of 2
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0, 5}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	assert.Empty(t, res.Findings)
	var noted bool
	for _, n := range res.Notes {
		noted = noted || strings.Contains(n, "never anchored")
	}
	assert.True(t, noted, "%+v", res.Notes)
}

// A partition inside the attested count whose roots and head were all removed
// is a whole-partition drop even when it is the only partition requested:
// nothing else in the run attests a count, so it must come from partition 0's
// verified head.
func TestScanExplicitWipedPartitionWithinAttestedCountIsFinding(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t) // partition 1 never added: no head, no roots
	res, err := Scan(context.Background(), Config{
		Partitions: []int{1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	var hit bool
	for _, f := range res.Findings {
		hit = hit || (f.Kind == KindPartitionCoverage && f.Partition == 1)
	}
	assert.True(t, hit, "expected a partition-coverage finding for partition 1: %+v", res.Findings)
}

// With no usable partition 0 head the count that would say whether an empty
// partition should exist cannot be learned, so the scan fails closed rather
// than reporting a clean result.
func TestScanEmptyPartitionWithoutPartitionZeroHeadIsError(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0] = nil
	anchor.heads[0] = nil

	_, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "partition count")
}

// With an explicit list that leaves out partition 0, an unusable partition 0
// head root (here: absent from the anchor) cannot be reported by scanning
// partition 0, so the scan must fail closed instead of noting the empty
// partition as "never anchored".
func TestScanExplicitListWithoutPartitionZeroAndUnusableHeadRootIsError(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	anchor.windows[0] = nil // partition 0's head still names root-1, which is gone

	_, err := Scan(context.Background(), Config{
		Partitions: []int{1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "partition count cannot be determined")
}

// nonHead drops anchor-head findings, for tests that tamper with a root which
// is also the partition's head and so legitimately trips the head cross-check.
func nonHead(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Kind != "anchor-head" {
			out = append(out, f)
		}
	}
	return out
}

func headFindings(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Kind == "anchor-head" {
			out = append(out, f)
		}
	}
	return out
}

func scanHead(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer) Result {
	t.Helper()
	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	return result
}

func TestScanHeadPointerMatchingSignedRootPasses(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	r := scanHead(t, kp, anchor, ns)
	assert.Empty(t, headFindings(r.Findings))
}

func TestScanHeadPointerLyingToSeqIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 3, NotaryTsTo: 2000}
	r := scanHead(t, kp, anchor, ns)
	require.Len(t, headFindings(r.Findings), 1)
	assert.Contains(t, headFindings(r.Findings)[0].Detail, "to_seq")
}

func TestScanHeadPointerLyingNotaryTsToIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 4, NotaryTsTo: 2001}
	r := scanHead(t, kp, anchor, ns)
	require.Len(t, headFindings(r.Findings), 1)
	assert.Contains(t, headFindings(r.Findings)[0].Detail, "notary_ts_to")
}

func TestScanHeadPointerNamingMissingRootIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.heads[0] = &AnchorPointer{RootID: "nope", ToSeq: 4, NotaryTsTo: 2000}
	r := scanHead(t, kp, anchor, ns)
	require.Len(t, headFindings(r.Findings), 1)
	assert.Contains(t, headFindings(r.Findings)[0].Detail, "does not exist")
}

func TestScanFoundLeafHashBinding(t *testing.T) {
	cases := []struct {
		name     string
		hash     func(real string) string
		wantFind bool
	}{
		{"matching passes", func(r string) string { return r }, false},
		{"mismatch is finding", func(string) string { return "tampered" }, true},
		{"missing is finding", func(string) string { return "" }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp, anchor, ns := setupClean(t)
			leaf := ns.leaves["root-0"][1]
			ns.existence[leaf.ID] = RecordExistenceRow{ID: leaf.ID, Found: true, LeafHashB64: tc.hash(leaf.LeafHashB64)}
			result, err := Scan(context.Background(), Config{
				Partitions: []int{0}, FromTS: 0, ToTS: 10000,
				Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
			})
			require.NoError(t, err)
			var got []Finding
			for _, f := range result.Findings {
				if f.Kind == KindExistenceResponse {
					got = append(got, f)
				}
			}
			if !tc.wantFind {
				assert.Empty(t, got)
				assert.Equal(t, 0, result.ExitCode)
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, leaf.ID, got[0].RecordID)
			assert.Equal(t, 2, result.ExitCode)
			// The record is reported present, so no counter-example may claim
			// it is missing.
			assert.False(t, got[0].Kind.Pinpointable())
		})
	}
}

func scanForExistence(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer) Result {
	t.Helper()
	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	return result
}

func TestScanRecordExistenceHealthyFullResponseHasNoFindings(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 0, result.ExitCode)
	assert.Empty(t, result.Findings)
}

func TestScanRecordExistenceOmittedRowIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	id := ns.leaves["root-0"][1].ID
	ns.omit[id] = true
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "findings: %+v", result.Findings)
	assert.Equal(t, KindRecordExistence, result.Findings[0].Kind)
	assert.Equal(t, id, result.Findings[0].RecordID)
	assert.Contains(t, result.Findings[0].Detail, "omitted")
}

func TestScanRecordExistenceUnrequestedRowIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	ns.unknown = []string{"never-requested"}
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	// The fake injects the unrequested row into every root's response.
	require.NotEmpty(t, result.Findings)
	for _, f := range result.Findings {
		assert.Equal(t, KindExistenceResponse, f.Kind)
		assert.Equal(t, "never-requested", f.RecordID)
		assert.Contains(t, f.Detail, "not requested")
	}
	// A stray row for an id that is not in the root says nothing about any
	// sealed record, so there is nothing to build a counter-example around.
	assert.Nil(t, result.Pinpointed, "%+v", result.Pinpointed)
}

func TestScanRecordExistenceDuplicateRowIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	id := ns.leaves["root-0"][0].ID
	ns.duplicate[id] = true
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "findings: %+v", result.Findings)
	assert.Equal(t, KindExistenceResponse, result.Findings[0].Kind)
	assert.Equal(t, id, result.Findings[0].RecordID)
	assert.Contains(t, result.Findings[0].Detail, "duplicate")
	// The record exists; the proxy just answered twice. A counter-example would
	// claim a sealed record is missing, which it is not.
	assert.Nil(t, result.Pinpointed, "%+v", result.Pinpointed)
}

// A response-shape finding that arrives first must not take the one
// counter-example slot from a genuine finding that follows it.
func TestScanResponseAnomalyDoesNotStealThePinpoint(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	dup := ns.leaves["root-0"][0].ID
	gone := ns.leaves["root-0"][1].ID
	ns.duplicate[dup] = true // raised first: the second row for leaf 0
	ns.existence[gone] = RecordExistenceRow{ID: gone, Found: false}
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	require.NotNil(t, result.Pinpointed, "the absent record must still be pinpointed")
	assert.Equal(t, KindRecordExistence, result.Pinpointed.Kind)
	assert.Equal(t, gone, result.Pinpointed.RecordID)
	assert.Contains(t, result.Pinpointed.Detail, "absent from the record store")
}

func leadingEdgeCfg(kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer, fromTS int64) Config {
	anchor.tier = "s3:provider-trusted-worm"
	return Config{
		Partitions: []int{0}, FromTS: fromTS, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	}
}

func TestScanS3LeadingEdgeDeletionIsChainFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Delete the leading root from enumeration; it remains fetchable by id.
	anchor.extraRoots["root-0"] = anchor.windows[0][0]
	anchor.windows[0] = anchor.windows[0][1:]

	result, err := Scan(context.Background(), leadingEdgeCfg(kp, anchor, ns, 0))
	require.NoError(t, err)
	// Window is [0,10000) yet root-0 (ts 1000) was not enumerated.
	assert.Equal(t, 2, result.ExitCode)
	var chain []Finding
	for _, f := range result.Findings {
		if f.Kind == KindChain && f.RootID == "root-1" {
			chain = append(chain, f)
		}
	}
	require.Len(t, chain, 1)
	assert.Contains(t, chain[0].Detail, "leading-edge")
}

func TestScanS3LegitimateBoundaryIsVerifiedNote(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Window starts after root-0 (ts 1000); root-1 (ts 2000) is first.
	result, err := Scan(context.Background(), leadingEdgeCfg(kp, anchor, ns, 1500))
	require.NoError(t, err)
	assert.Empty(t, result.Findings)
	require.NotEmpty(t, result.Notes)
	assert.Contains(t, result.Notes[0], "leading edge verified")
}

func TestScanS3LeadingEdgeHashMismatchIsChainFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Validly re-signed, so only the chain link is wrong.
	tampered := resigned(kp, anchor.windows[0][0], func(r *notaryv1.SignedRoot) { r.RootHash = kp.digest([]byte("other")) })
	anchor.extraRoots["root-0"] = tampered
	anchor.windows[0] = anchor.windows[0][1:]

	result, err := Scan(context.Background(), leadingEdgeCfg(kp, anchor, ns, 1500))
	require.NoError(t, err)
	var chain []Finding
	for _, f := range result.Findings {
		if f.Kind == "chain" {
			chain = append(chain, f)
		}
	}
	require.Len(t, chain, 1)
}

type countingFetchAnchor struct {
	*fakeAnchorClient
	fetches int
}

func (c *countingFetchAnchor) FetchRoot(ctx context.Context, p int, id string) (*EnumeratedRoot, error) {
	c.fetches++
	return c.fakeAnchorClient.FetchRoot(ctx, p, id)
}

func TestScanS3GenesisFirstRootDoesNotFetch(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.heads[0] = nil // head fetch would also call FetchRoot
	ca := &countingFetchAnchor{fakeAnchorClient: anchor}
	cfg := leadingEdgeCfg(kp, anchor, ns, 0)
	cfg.Anchor = ca
	result, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	// The missing head is itself a finding; nothing else is.
	require.Len(t, result.Findings, 1, "%+v", result.Findings)
	assert.Equal(t, KindMissingHead, result.Findings[0].Kind)
	assert.Equal(t, 0, ca.fetches)
}

func leadingEdgePredecessor(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, mutate func(r *notaryv1.SignedRoot) (resign bool)) {
	t.Helper()
	pred := anchor.windows[0][0]
	edited := proto.Clone(pred.Root).(*notaryv1.SignedRoot)
	resign := mutate(edited)
	var out EnumeratedRoot
	if resign {
		out = resigned(kp, pred, func(r *notaryv1.SignedRoot) { proto.Reset(r); proto.Merge(r, edited) })
	} else {
		out = editedUnsigned(pred, func(r *notaryv1.SignedRoot) { proto.Reset(r); proto.Merge(r, edited) })
	}
	anchor.extraRoots["root-0"] = out
	anchor.windows[0] = anchor.windows[0][1:]
}

func findingsOfKind(r Result, kind FindingKind) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

func TestScanS3LeadingEdgePredecessorBadSignatureIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Forged earlier notary_ts_to without re-signing.
	leadingEdgePredecessor(t, kp, anchor, func(r *notaryv1.SignedRoot) bool {
		r.NotaryTsTo = 1
		return false
	})
	result, err := Scan(context.Background(), leadingEdgeCfg(kp, anchor, ns, 1500))
	require.NoError(t, err)
	sigs := findingsOfKind(result, "root-signature")
	require.Len(t, sigs, 1)
	assert.Equal(t, "root-0", sigs[0].RootID)
	for _, n := range result.Notes {
		assert.NotContains(t, n, "leading edge verified")
	}
}

func TestScanS3LeadingEdgePredecessorAnchorProofFailureIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.extraRoots["root-0"] = anchor.windows[0][0]
	anchor.windows[0] = anchor.windows[0][1:]
	anchor.proofOverride = map[string]AnchorProofResult{"root-0": {OK: false, Detail: "bad proof"}}
	result, err := Scan(context.Background(), leadingEdgeCfg(kp, anchor, ns, 1500))
	require.NoError(t, err)
	ap := findingsOfKind(result, "anchor-proof")
	require.Len(t, ap, 1)
	assert.Equal(t, "root-0", ap[0].RootID)
}

type keyTSAnchor struct {
	*fakeAnchorClient
	keyTS int64
	err   error
}

func (k *keyTSAnchor) FetchRoot(ctx context.Context, p int, id string) (*EnumeratedRoot, error) {
	r, err := k.fakeAnchorClient.FetchRoot(ctx, p, id)
	if k.err != nil && id == "root-0" {
		return nil, k.err
	}
	if r != nil && id == "root-0" {
		r.KeyTS, r.HasKeyTS = k.keyTS, true
	}
	return r, err
}

func TestScanS3LeadingEdgePredecessorKeyTSMismatchIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.extraRoots["root-0"] = anchor.windows[0][0]
	anchor.windows[0] = anchor.windows[0][1:]
	cfg := leadingEdgeCfg(kp, anchor, ns, 1500)
	cfg.Anchor = &keyTSAnchor{fakeAnchorClient: anchor, keyTS: 5} // signed ts is 1000
	result, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	lm := findingsOfKind(result, "listing-mismatch")
	require.Len(t, lm, 1)
	assert.Contains(t, lm[0].Detail, "object key timestamp")
}

func TestScanS3LeadingEdgeHealthyPredecessorKeyTSMatchUnchanged(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.extraRoots["root-0"] = anchor.windows[0][0]
	anchor.windows[0] = anchor.windows[0][1:]
	cfg := leadingEdgeCfg(kp, anchor, ns, 1500)
	cfg.Anchor = &keyTSAnchor{fakeAnchorClient: anchor, keyTS: 1000}
	result, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Empty(t, result.Findings)
}

func TestScanS3LeadingEdgeAmbiguousPredecessorIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.windows[0] = anchor.windows[0][1:]
	cfg := leadingEdgeCfg(kp, anchor, ns, 1500)
	cfg.Anchor = &keyTSAnchor{fakeAnchorClient: anchor, err: fmt.Errorf("x: %w", ErrAmbiguousRoot)}
	result, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	chain := findingsOfKind(result, "chain")
	require.Len(t, chain, 1)
	assert.Contains(t, chain[0].Detail, "ambiguous")
}

// Two roots sharing a notary_ts_to must be ordered by prev_root_id chain, not
// by the lexical root_id order an anchor (S3 key order, immudb index) returns.
// Two roots sharing a notary_ts_to are taken in chain order (so the listing order
// raises no "out of order" finding), but the tie itself violates the chain rule
// that notary_ts_to strictly increases and is reported once.
func TestScanEqualNotaryTsOrderedByChain(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	// Chain order: root-z (genesis) -> root-a. Lexical order is the reverse.
	b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil)
	rootHash1 := b1.root.hash()
	b2 := buildBatch(t, kp, 0, 1, 3, 2, 1000, "root-z", rootHash1)

	anchor.windows[0] = []EnumeratedRoot{
		rootAs("root-a", b2.root),
		rootAs("root-z", b1.root),
	}
	anchor.heads[0] = &AnchorPointer{RootID: "root-a", ToSeq: 4}
	ns.leaves["root-z"] = b1.leaves
	ns.leaves["root-a"] = b2.leaves

	var ps partitionScan
	o := newRootOrderer(SliceRoots(anchor.windows[0]), 0, &ps)
	r0, _, _ := o.next(context.Background())
	r1, _, _ := o.next(context.Background())
	require.Equal(t, "root-z", r0.RootID)
	require.Equal(t, "root-a", r1.RootID)

	result, err := Scan(context.Background(), Config{
		Partitions:   []int{0},
		FromTS:       0,
		ToTS:         10000,
		Anchor:       anchor,
		Notary:       ns.client(),
		NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "%+v", result.Findings)
	f := result.Findings[0]
	assert.Equal(t, KindChain, f.Kind)
	assert.Equal(t, "root-a", f.RootID) // the second of the tie, in chain order
	assert.Contains(t, f.Detail, "not strictly increasing")
	assert.Equal(t, 2, result.RootsWalked)
}

// Two roots that name the same predecessor are a fork: the second is reported
// as one rather than as a generic broken link.
func TestScanForkedChainIsAFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	b1 := buildBatch(t, kp, 0, 1, 0, 2, 1000, "", nil)
	b2 := buildBatch(t, kp, 0, 1, 2, 2, 2000, "root-1", b1.root.hash())
	b3 := buildBatch(t, kp, 0, 1, 4, 2, 3000, "root-1", b1.root.hash()) // also follows root-1
	anchor.windows[0] = []EnumeratedRoot{rootAs("root-1", b1.root), rootAs("root-2", b2.root), rootAs("root-3", b3.root)}
	anchor.heads[0] = &AnchorPointer{RootID: "root-3", ToSeq: 5}
	ns.leaves["root-1"], ns.leaves["root-2"], ns.leaves["root-3"] = b1.leaves, b2.leaves, b3.leaves

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	var found bool
	for _, f := range result.Findings {
		found = found || (f.Kind == KindChain && f.RootID == "root-3" && strings.Contains(f.Detail, "fork"))
	}
	assert.True(t, found, "%+v", result.Findings)
}

func TestScanDuplicatePartitionsScannedOnce(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.heads[0] = &AnchorPointer{RootID: "nope", ToSeq: 4, NotaryTsTo: 2000}
	result, err := Scan(context.Background(), Config{
		Partitions: []int{0, 0, 0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, result.PartitionsWalked)
	assert.Len(t, result.Partitions, 1)
	assert.Len(t, headFindings(result.Findings), 1)
}

func immudbLeadingEdgeCfg(kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer, fromTS int64) Config {
	cfg := leadingEdgeCfg(kp, anchor, ns, fromTS)
	anchor.tier = "immudb:test"
	return cfg
}

// The immudb chain walk stops at the window floor without verifying it, so
// the floor root must get the leading-edge checks (forged notary_ts_to hides
// the first roots of the window).
func TestScanImmudbLeadingEdgeForgedFloorIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	leadingEdgePredecessor(t, kp, anchor, func(r *notaryv1.SignedRoot) bool {
		r.NotaryTsTo = 1 // moved before fromTS, not re-signed
		return false
	})
	result, err := Scan(context.Background(), immudbLeadingEdgeCfg(kp, anchor, ns, 1500))
	require.NoError(t, err)
	require.Len(t, findingsOfKind(result, "root-signature"), 1)
	for _, n := range result.Notes {
		assert.NotContains(t, n, "leading edge verified")
	}
}

func TestScanImmudbLeadingEdgeHealthyBoundaryUnchanged(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	result, err := Scan(context.Background(), immudbLeadingEdgeCfg(kp, anchor, ns, 1500))
	require.NoError(t, err)
	assert.Empty(t, result.Findings)
	require.NotEmpty(t, result.Notes)
	assert.Contains(t, result.Notes[0], "leading edge verified")
}

func TestScanImmudbLeadingEdgeGenesisUnchanged(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	result, err := Scan(context.Background(), immudbLeadingEdgeCfg(kp, anchor, ns, 0))
	require.NoError(t, err)
	assert.Empty(t, result.Findings)
}

func TestScanRejectsNilClients(t *testing.T) {
	_, err := Scan(context.Background(), Config{Partitions: []int{1}})
	assert.ErrorContains(t, err, "Notary")
	_, err = Scan(context.Background(), Config{Partitions: []int{1}, Notary: &NotaryClient{}})
	assert.ErrorContains(t, err, "Anchor")
	_, err = Scan(context.Background(), Config{Partitions: []int{1}, Notary: &NotaryClient{}, Anchor: newFakeAnchorClient()})
	assert.ErrorContains(t, err, "NotaryPubKey")
}

func TestSafeBodyTruncatesAndEscapes(t *testing.T) {
	out := safeBody([]byte("a\x1b[31m" + string(make([]byte, 400))))
	assert.NotContains(t, out, "\x1b")
	assert.Contains(t, out, "(truncated)")
}

func malformedHead(partition int) error {
	return &MalformedHeadError{Partition: partition, Detail: "root-id, to-seq and a positive notary-ts-to are required"}
}

func kindsOf(res Result) map[string]int {
	out := map[string]int{}
	for _, f := range res.Findings {
		out[string(f.Kind)]++
	}
	return out
}

// An unusable head pointer is tamper evidence like any forged pointer: one
// anchor-head finding for that partition, the other partitions still scanned,
// and no duplicate "missing head" finding describing the same pointer as absent.
func TestScanMalformedHeadIsOneFindingAndScanContinues(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	anchor.headErr[1] = malformedHead(1)
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err, "a malformed pointer must be a finding, not an aborted scan")
	assert.Equal(t, 2, res.ExitCode)
	assert.Equal(t, map[string]int{"anchor-head": 1}, kindsOf(res), "%+v", res.Findings)
	assert.Equal(t, 1, res.Findings[0].Partition)
	assert.Contains(t, res.Findings[0].Detail, "unusable")
	assert.Equal(t, 2, res.PartitionsWalked)
	assert.Equal(t, 7, res.LeavesCensused, "both partitions' roots are still walked and their leaves checked")
}

// With no roots and an unusable head the partition must not additionally be
// reported as wiped ("no roots, no head"): the pointer is not absent.
func TestScanMalformedHeadWithNoRootsIsNotAlsoAWholePartitionDrop(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t) // partition 1 has no roots
	anchor.headErr[1] = malformedHead(1)
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"anchor-head": 1}, kindsOf(res), "%+v", res.Findings)
}

// Only content-level invalidity becomes a finding. A failure to read the
// pointer at all is an infrastructure error and still aborts with an error.
func TestScanHeadReadFailureStillAborts(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	anchor.headErr[1] = errors.New("connection refused")
	_, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "connection refused")
}

// All-partitions mode learns the signed partition_count through partition 0's
// head. If that pointer is unusable the set is unknown: ask for --partitions
// rather than guess.
func TestScanAllPartitionsMalformedPartitionZeroHeadAsksForExplicitList(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	anchor.headErr[0] = malformedHead(0)
	_, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--partitions")
	assert.Contains(t, err.Error(), "unusable")
}

// addPartition1 gives setupTwoPartitions' deployment a healthy partition 1
// whose roots attest partitionCount.
func addPartition1(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer, partitionCount int) {
	t.Helper()
	b := buildBatch(t, kp, 1, partitionCount, 0, 2, 1500, "", nil)
	anchor.windows[1] = []EnumeratedRoot{rootAs("p1-root-0", b.root)}
	anchor.heads[1] = &AnchorPointer{RootID: "p1-root-0", ToSeq: 1}
	ns.leaves["p1-root-0"] = b.leaves
}

func allPartitionsCfg(kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer) Config {
	return Config{AllPartitions: true, FromTS: 0, ToTS: 10000, Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring}
}

func TestScanAllPartitionsResolvesFromAttestedCount(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	res, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	assert.Equal(t, 2, res.PartitionsWalked)
	assert.True(t, res.AllPartitions)
	assert.Equal(t, int64(2), res.AttestedPartitionCount)
	assert.Empty(t, res.UnscannedPartitions)
}

// The point of resolving from the signed count: a partition an attacker wiped
// entirely is still expected, so the omission can no longer hide behind a
// partition list the user never wrote.
func TestScanAllPartitionsWholePartitionDropIsFinding(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t) // partition 1 never added: no head, no roots
	res, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	var hit bool
	for _, f := range res.Findings {
		hit = hit || (f.Kind == "partition-coverage" && f.Partition == 1)
	}
	assert.True(t, hit, "expected a partition-coverage finding for partition 1: %+v", res.Findings)
}

// Partition 0's head root attests 2, but partition 1's roots attest 3 (a
// partition was added since): the second pass widens the set to 0..2.
func TestScanAllPartitionsWidensWhenScannedRootsAttestMore(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 3)
	res, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 3, res.PartitionsWalked)
	assert.Equal(t, int64(3), res.AttestedPartitionCount)
	var hit bool
	for _, f := range res.Findings {
		hit = hit || (f.Kind == "partition-coverage" && f.Partition == 2)
	}
	assert.True(t, hit, "partition 2 is attested but absent: %+v", res.Findings)
}

// After a pass, the scan widens only when the scanned roots attest more
// partitions. An interrupt then must surface as an error: a clean-looking
// result would let the checkpoint mark unscanned partitions complete.
func TestNextPartitionCount(t *testing.T) {
	cancelled := context.Canceled
	for name, tc := range map[string]struct {
		attested     int64
		n            int
		haveFindings bool
		ctxErr       error
		want         int
		wantErr      error
	}{
		"count already covered":        {attested: 2, n: 2, want: 0},
		"fewer attested than scanned":  {attested: 1, n: 2, want: 0},
		"wider set attested":           {attested: 3, n: 2, want: 3},
		"fail-fast keeps its finding":  {attested: 3, n: 2, haveFindings: true, ctxErr: cancelled, want: 0},
		"a finding blocks widening":    {attested: 3, n: 2, haveFindings: true, want: 0},
		"interrupted before widening":  {attested: 3, n: 2, ctxErr: cancelled, wantErr: cancelled},
		"interrupt after the last set": {attested: 2, n: 2, ctxErr: cancelled, want: 0},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := nextPartitionCount(tc.attested, tc.n, tc.haveFindings, tc.ctxErr)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	_, err := nextPartitionCount(maxAutoPartitions+1, 1, false, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--partitions")
}

// ctxAnchor makes the in-memory anchor honour cancellation as a network client
// does: a call on a cancelled context fails instead of answering.
type ctxAnchor struct{ *fakeAnchorClient }

func (a ctxAnchor) AnchorHead(ctx context.Context, partition int) (*AnchorPointer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return a.fakeAnchorClient.AnchorHead(ctx, partition)
}

// --fail-fast stops the first pass on a finding raised after its workers have
// finished (here, partitions signed under different hash algorithms) while the
// roots attest a wider partition set. The widened second pass must not then
// run: it would reset the findings sink and fail on the cancelled context,
// reporting nothing for a scan that did find something.
func TestScanAllPartitionsFailFastDoesNotWidenAfterFinding(t *testing.T) {
	kp0 := genTestKeyPairAlg(t, notaryv1.HashAlgorithm_SHA_384)
	kp1 := genTestKeyPairAlg(t, notaryv1.HashAlgorithm_SHA_256)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	b0 := buildBatch(t, kp0, 0, 2, 0, 3, 1000, "", nil)
	b1 := buildBatch(t, kp1, 1, 3, 0, 3, 1000, "", nil) // attests 3 partitions, not 2
	anchor.windows[0] = []EnumeratedRoot{rootAs("p0-root", b0.root)}
	anchor.windows[1] = []EnumeratedRoot{rootAs("p1-root", b1.root)}
	anchor.heads[0] = &AnchorPointer{RootID: "p0-root", ToSeq: 2}
	anchor.heads[1] = &AnchorPointer{RootID: "p1-root", ToSeq: 2}
	ns.leaves["p0-root"], ns.leaves["p1-root"] = b0.leaves, b1.leaves
	ring, err := verify.NewKeyring(kp0.pub, kp1.pub)
	require.NoError(t, err)

	cfg := allPartitionsCfg(kp0, anchor, ns)
	cfg.Anchor = ctxAnchor{anchor}
	cfg.NotaryPubKey = ring
	cfg.FailFast = true
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	require.Equal(t, 1, res.FindingsTotal, "the finding that stopped the scan must survive: %+v", res.Findings)
	assert.Equal(t, KindChain, res.Findings[0].Kind)
	assert.Contains(t, res.Findings[0].Detail, "mixing hash algorithms is rejected")
}

// An edited partition_count fails its root's signature and must not steer the
// partition set: the scan reports the bad signature and does not fan out to
// the number nobody signed.
func TestScanAllPartitionsIgnoresUnsignedPartitionCount(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	anchor.freezeHead(0)
	for i := range anchor.windows[0] {
		// edited after signing
		anchor.windows[0][i] = editedUnsigned(anchor.windows[0][i], func(r *notaryv1.SignedRoot) { r.PartitionCount = 50 })
	}
	res, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.LessOrEqual(t, res.PartitionsWalked, 2)
	var sig bool
	for _, f := range res.Findings {
		sig = sig || f.Kind == "root-signature"
	}
	assert.True(t, sig, "%+v", res.Findings)
}

func TestScanAllPartitionsRefusesAbsurdAttestedCount(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	huge := buildSignedRoot(t, kp, kp.placeholder(), 0, 5000, 1, 4, 4, 2000, "", nil)
	anchor.extraRoots["huge"] = rootAs("huge", huge)
	anchor.heads[0] = &AnchorPointer{RootID: "huge", ToSeq: 4}
	_, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--partitions")
}

// Partition 0 without a head must not collapse all-partitions mode to n=1.
func TestScanAllPartitionsMissingHeadZeroFailsClosed(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor, ns := newFakeAnchorClient(), newFakeNotaryServer(t)
	_, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--partitions")
}

func TestScanExplicitPartitionsWinOverAllPartitions(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	cfg := allPartitionsCfg(kp, anchor, ns)
	cfg.Partitions = []int{1}
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 1, res.PartitionsWalked)
	assert.False(t, res.AllPartitions)
	assert.Equal(t, []int{0}, res.UnscannedPartitions)
}

// An index/chain disagreement from the anchor is a chain finding (exit 2), not
// an aborted scan (exit 3), and the partition's other checks are skipped. In
// particular the partition must not ALSO be reported as a wiped partition
// ("no roots, no head") just because its roots were never read.
func TestScanChainInconsistencyFromAnchorIsFinding(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	anchor.enumerateErr[1] = &ChainInconsistencyError{Partition: 1, RootID: "root-x", Detail: "root-x is not on the signed chain"}
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err, "must be a finding, not an error")
	assert.Equal(t, 2, res.ExitCode)
	require.Len(t, res.Findings, 1, "%+v", res.Findings)
	assert.Equal(t, KindChain, res.Findings[0].Kind)
	assert.Equal(t, "root-x", res.Findings[0].RootID)
	assert.Equal(t, 1, res.Findings[0].Partition)
}

// Same for the absent-predecessor path: one chain finding, no spurious
// partition-coverage finding for the partition whose enumeration it cut short.
func TestScanAbsentPredecessorDoesNotAlsoReportPartitionCoverage(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	anchor.enumerateErr[1] = &AbsentPredecessorError{Partition: 1, PredecessorID: "gone", NamedBy: "root-y"}
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0, 1}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1, "%+v", res.Findings)
	assert.Equal(t, KindChain, res.Findings[0].Kind)
}

// A head root whose signature verifies but that attests no usable
// partition_count (a genuine root always carries one, >= 1) leaves the
// partition set unknown. All-partitions mode must not fall back to scanning
// partition 0 alone and exit 0: that is the same silent guess it refuses when
// the head is missing or malformed.
func TestScanAllPartitionsSignedHeadWithoutUsableCountFailsClosed(t *testing.T) {
	build := func(t *testing.T, mutate func(root *notaryv1.SignedRoot)) (*fakeAnchorClient, *fakeNotaryServer, testKeyPair) {
		t.Helper()
		kp := genTestKeyPair(t)
		anchor, ns := newFakeAnchorClient(), newFakeNotaryServer(t)
		b := buildBatch(t, kp, 0, 2, 0, 3, 1000, "", nil)
		mutate(b.root.root)
		anchor.windows[0] = []EnumeratedRoot{rootAs("root-0", b.root)}
		anchor.heads[0] = &AnchorPointer{RootID: "root-0", ToSeq: 2, NotaryTsTo: 1000}
		ns.leaves["root-0"] = b.leaves
		return anchor, ns, kp
	}
	// A count of zero is also what an absent field decodes to.
	for name, mutate := range map[string]func(root *notaryv1.SignedRoot){
		"zero": func(root *notaryv1.SignedRoot) { root.PartitionCount = 0 },
	} {
		anchor, ns, kp := build(t, mutate)
		res, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
		require.Error(t, err, "%s: must not silently scan partition 0 only (got %+v)", name, res)
		assert.Contains(t, err.Error(), "--partitions", name)
		assert.Contains(t, err.Error(), "partition_count", name)
	}

	// Control: the same fixture with an honest count scans cleanly.
	anchor, ns, kp := build(t, func(*notaryv1.SignedRoot) {})
	res, err := Scan(context.Background(), allPartitionsCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.PartitionsWalked)
}

func TestScanRejectsAnOversizedExistenceBatch(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	_, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		RecordExistenceBatchSize: MaxRecordExistenceBatchSize + 1,
	})
	require.ErrorContains(t, err, "RecordExistenceBatchSize")
}
