//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// neverSealed is a partition-0 never-sealed heartbeat (spec "Heartbeat roots"):
// tree_size 0 and from_seq == to_seq == 2^64-1.
func neverSealed(t *testing.T, kp testKeyPair, notaryTs int64) rootFixture {
	t.Helper()
	return buildSignedRoot(t, kp, kp.placeholder(), 0, 1, 0, -1, -1, notaryTs, "", nil)
}

func singlePartitionCfg(kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer) Config {
	return Config{Partitions: []int{0}, FromTS: 0, ToTS: 10000, Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring}
}

func findingKinds(res Result) []FindingKind {
	var out []FindingKind
	for _, f := range res.Findings {
		out = append(out, f.Kind)
	}
	return out
}

func TestCoveredRangeMapsNeverSealedHeartbeatToMinusOne(t *testing.T) {
	kp := genTestKeyPair(t)
	from, to, ok := coveredRange(neverSealed(t, kp, 1000).root)
	assert.True(t, ok)
	assert.Equal(t, int64(-1), from)
	assert.Equal(t, int64(-1), to)

	// Only a heartbeat carries the sentinel: a batch root with it is unusable.
	batch := buildSignedRoot(t, kp, kp.placeholder(), 0, 1, 2, -1, -1, 1000, "", nil)
	_, _, ok = coveredRange(batch.root)
	assert.False(t, ok)

	// Any other value beyond int64 stays unusable.
	huge := buildSignedRoot(t, kp, kp.placeholder(), 0, 1, 0, 0, 0, 1000, "", nil)
	huge.root.ToSeq = math.MaxInt64 + 1
	_, _, ok = coveredRange(huge.root)
	assert.False(t, ok)
}

// A partition whose tip is its never-sealed heartbeat scans clean, both with
// an explicit partition and in all-partitions mode (where the head of partition
// 0 supplies the count).
func TestScanNeverSealedPartitionIsClean(t *testing.T) {
	for name, cfgFor := range map[string]func(testKeyPair, *fakeAnchorClient, *fakeNotaryServer) Config{
		"explicit":       singlePartitionCfg,
		"all-partitions": allPartitionsCfg,
	} {
		t.Run(name, func(t *testing.T) {
			kp := genTestKeyPair(t)
			anchor := newFakeAnchorClient()
			ns := newFakeNotaryServer(t)
			anchor.windows[0] = []EnumeratedRoot{rootAs("nsh", neverSealed(t, kp, 1000))}
			anchor.heads[0] = &AnchorPointer{RootID: "nsh", ToSeq: -1}

			res, err := Scan(context.Background(), cfgFor(kp, anchor, ns))
			require.NoError(t, err)
			assert.Equal(t, 0, res.ExitCode, "findings: %+v", res.Findings)
			assert.Empty(t, res.Findings)
		})
	}
}

// The first batch after a never-sealed heartbeat starts at its own from_seq:
// no offset precedes it, so neither a contiguity finding nor a non-leaf count.
func TestScanFirstBatchAfterNeverSealedHeartbeatIsClean(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	nsh := neverSealed(t, kp, 1000)
	b := buildBatch(t, kp, 0, 1, 100, 2, 2000, "nsh", nsh.hash())
	anchor.windows[0] = []EnumeratedRoot{rootAs("nsh", nsh), rootAs("r1", b.root)}
	anchor.heads[0] = &AnchorPointer{RootID: "r1", ToSeq: 101}
	ns.leaves["r1"] = b.leaves

	res, err := Scan(context.Background(), singlePartitionCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode, "findings: %+v", res.Findings)
	assert.Zero(t, res.NonLeafOffsets)
}

// A heartbeat that follows a real root must still re-assert its to_seq; a
// never-sealed heartbeat there does not.
func TestScanNeverSealedHeartbeatAfterRealRootIsContiguityFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	b := buildBatch(t, kp, 0, 1, 0, 2, 1000, "", nil)
	nsh := buildSignedRoot(t, kp, kp.placeholder(), 0, 1, 0, -1, -1, 2000, "r0", b.root.hash())
	anchor.windows[0] = []EnumeratedRoot{rootAs("r0", b.root), rootAs("nsh", nsh)}
	anchor.heads[0] = &AnchorPointer{RootID: "nsh", ToSeq: -1}
	ns.leaves["r0"] = b.leaves

	res, err := Scan(context.Background(), singlePartitionCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.Contains(t, findingKinds(res), KindContiguity)
}

// The review's Consequence A: the window holds the genesis heartbeat and the
// partition's real roots, an index hides the real roots, and the head names the
// last of them. The scan must not read the lone heartbeat as a complete window.
func TestScanWithheldBodyBehindNeverSealedHeartbeatIsTailTruncation(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	nsh := neverSealed(t, kp, 1000)
	b1 := buildBatch(t, kp, 0, 1, 0, 3, 2000, "nsh", nsh.hash())
	b2 := buildBatch(t, kp, 0, 1, 3, 2, 3000, "r1", b1.root.hash())
	anchor.windows[0] = []EnumeratedRoot{rootAs("nsh", nsh), rootAs("r1", b1.root), rootAs("r2", b2.root)}
	anchor.indexHidden["r1"], anchor.indexHidden["r2"] = true, true
	anchor.heads[0] = &AnchorPointer{RootID: "r2", ToSeq: 4}
	ns.leaves["r1"], ns.leaves["r2"] = b1.leaves, b2.leaves

	res, err := Scan(context.Background(), singlePartitionCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode, "a withheld body must not read as clean")
	assert.Contains(t, findingKinds(res), KindTailTruncation)
}

// A signed range the scan cannot represent must fail closed in the ordering and
// tail checks, not be skipped.
func TestScanUnrepresentableCoveredRangeFailsClosed(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	b := buildBatch(t, kp, 0, 1, 0, 2, 1000, "", nil)
	bad := resigned(kp, rootAs("r0", b.root), func(r *notaryv1.SignedRoot) { r.ToSeq = math.MaxInt64 + 1 })
	anchor.windows[0] = []EnumeratedRoot{bad}
	anchor.heads[0] = &AnchorPointer{RootID: "r0", ToSeq: 1}
	ns.leaves["r0"] = b.leaves

	res, err := Scan(context.Background(), singlePartitionCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	kinds := findingKinds(res)
	assert.Contains(t, kinds, KindContiguity)
	assert.Contains(t, kinds, KindTailTruncation)
}

// A checkpoint boundary on a never-sealed heartbeat records the signed to_seq
// verbatim and matches itself on resume; a different root does not.
func TestCheckResumeBoundaryNeverSealedHeartbeat(t *testing.T) {
	kp := genTestKeyPair(t)
	nsh := rootAs("nsh", neverSealed(t, kp, 1000))
	ps := &partitionScan{}
	b := ps.snapshotRoot(nsh).boundary
	assert.Equal(t, ^uint64(0), b.ToSeq)
	assert.Equal(t, auditcore.B64URLEncode(nsh.Root.GetRootHash()), b.RootHashB64)
	assert.Empty(t, checkResumeBoundary(0, nsh, b))

	other := resigned(kp, nsh, func(r *notaryv1.SignedRoot) { r.FromSeq, r.ToSeq = 0, 0 })
	assert.NotEmpty(t, checkResumeBoundary(0, other, b), "a changed to_seq must be a finding")
}

// The first pass raised a finding and the roots attest a wider set. Widening
// would reset the findings sink and could lose the finding to a later failure,
// so the scan stops there and names the partitions it did not scan.
func TestScanAllPartitionsDoesNotWidenAfterFindingWithoutFailFast(t *testing.T) {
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
	cfg.NotaryPubKey = ring
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.Equal(t, 2, res.PartitionsWalked, "must not widen to the attested 3 after a finding")
	assert.Equal(t, []int{2}, res.UnscannedPartitions)
	assert.Positive(t, res.FindingsTotal, "the first pass's finding must survive")
}
