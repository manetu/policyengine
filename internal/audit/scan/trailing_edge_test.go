//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func lastRootHash(a *fakeAnchorClient, partition int) []byte {
	w := a.windows[partition]
	return w[len(w)-1].Root.GetRootHash()
}

func rootHashOf(r EnumeratedRoot) []byte { return r.Root.GetRootHash() }

// historicalChain builds roots t1=1000 .. t4=4000 (chained), a later root
// "root-later" at 50000 chained to t4 which is also the head, and scans
// [from, to).
func historicalChain(t *testing.T) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	var prevID string
	var prevHash []byte
	seq := int64(0)
	for i, ts := range []int64{1000, 2000, 3000, 4000} {
		id := "r" + string(rune('1'+i))
		b := buildBatch(t, kp, 0, 1, seq, 2, ts, prevID, prevHash)
		seq += 2
		anchor.windows[0] = append(anchor.windows[0], rootAs(id, b.root))
		ns.leaves[id] = b.leaves
		prevID, prevHash = id, b.root.hash()
	}
	anchor.setChainedHead(t, kp, 0, &AnchorPointer{RootID: "root-later", ToSeq: 99, NotaryTsTo: 50000}, "r4", prevHash)
	return kp, anchor, ns
}

func runTrailing(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer, from, to int64) Result {
	t.Helper()
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: from, ToTS: to,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	return res
}

func hasKind(res Result, kind FindingKind) bool {
	for _, f := range res.Findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

func TestTrailingEdgeHealthyHistoricalWindow(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	// Window [0,3500) holds r1..r3; the first root after it is r4.
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
}

func TestTrailingEdgeDroppedTailRootsIndexHidesLastK(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	anchor.indexHidden["r3"] = true
	anchor.indexHidden["r2"] = true
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "tail-truncation"), "%+v", res.Findings)
}

func TestTrailingEdgeIndexAlsoHidesFirstRootAfterWindow(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	anchor.indexHidden["r3"] = true
	anchor.indexHidden["r4"] = true // candidate becomes root-later; walk recovers
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "tail-truncation"), "%+v", res.Findings)
}

func TestTrailingEdgeWholeWindowWipeIsFindingNotIdle(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	for _, id := range []string{"r2", "r3"} {
		anchor.indexHidden[id] = true
	}
	// Window [1500,3500) holds r2, r3 only; both hidden.
	res := runTrailing(t, kp, anchor, ns, 1500, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "partition-coverage"), "%+v", res.Findings)
	require.Len(t, res.Partitions, 1)
	assert.False(t, res.Partitions[0].Idle)
}

func TestTrailingEdgeGenuinelyEmptyWindowIsIdle(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	// [2100,2900) has no roots between r2 (2000) and r3 (3000).
	res := runTrailing(t, kp, anchor, ns, 2100, 2900)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	require.Len(t, res.Partitions, 1)
	assert.True(t, res.Partitions[0].Idle)
}

func TestTrailingEdgeUnsignedWalkedRootIsFinding(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	// Tamper r4's signed payload (it is the first root after the window).
	anchor.windows[0][3] = editedUnsigned(anchor.windows[0][3], func(r *notaryv1.SignedRoot) { r.TreeSize = 99 })
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "root-signature"), "%+v", res.Findings)
}

func TestTrailingEdgeForgedIndexRowStaleRootIsFinding(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	// Window [1500,3500): the attacker hides r2,r3 and forges a row naming r3
	// (signed ts 3000 < ToTS) as the first root at or after the window end.
	anchor.indexHidden["r2"] = true
	anchor.indexHidden["r3"] = true
	r3 := anchor.windows[0][2]
	anchor.indexForce = map[int]*EnumeratedRoot{0: &r3}
	res := runTrailing(t, kp, anchor, ns, 1500, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "listing-mismatch"), "%+v", res.Findings)
}

func TestTrailingEdgeForgedIndexRowLastKDeletedIsFinding(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	anchor.indexHidden["r3"] = true
	anchor.indexHidden["r2"] = true
	r1 := anchor.windows[0][0]
	anchor.indexForce = map[int]*EnumeratedRoot{0: &r1}
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "listing-mismatch"), "%+v", res.Findings)
}

func TestTrailingEdgeForgedIndexRowOtherPartitionIsFinding(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	other := buildSignedRoot(t, kp, kp.placeholder(), 1, 2, 1, 0, 1, 60000, "", nil)
	anchor.indexHidden["r2"] = true
	anchor.indexHidden["r3"] = true
	forcedOther := rootAs("other-p1", other)
	anchor.indexForce = map[int]*EnumeratedRoot{0: &forcedOther}
	res := runTrailing(t, kp, anchor, ns, 1500, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "listing-mismatch"), "%+v", res.Findings)
}

// s3Finder serves FirstRootAtOrAfter from a real S3Client over a fake bucket,
// everything else from the fake anchor.
type s3Finder struct {
	*fakeAnchorClient
	s3 *S3Client
}

func (f s3Finder) FirstRootAtOrAfter(ctx context.Context, partition int, ts int64) (*EnumeratedRoot, error) {
	return f.s3.FirstRootAtOrAfter(ctx, partition, ts)
}

func TestTrailingEdgeS3PlantedLaterKeyCopyIsFinding(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	anchor.indexHidden["r2"] = true
	anchor.indexHidden["r3"] = true
	api := newFakeS3API()
	body := anchor.windows[0][2].Envelope                                     // r3, signed ts 3000
	api.putWORM(objectKey(0, 4500, "r3"), body, time.Now().Add(24*time.Hour)) // planted under a later key
	a := s3Finder{anchor, &S3Client{Client: api, Bucket: "test"}}
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 1500, ToTS: 3500,
		Anchor: a, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "listing-mismatch"), "%+v", res.Findings)
}

// Deleting the head pointer must not disable the trailing edge.
func TestTrailingEdgeMissingHeadWithRootsAfterWindowIsFinding(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	delete(anchor.heads, 0)
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "missing-head"), "%+v", res.Findings)
}

func TestTrailingEdgeMissingHeadWithInWindowRootsIsFinding(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	delete(anchor.heads, 0)
	res := runTrailing(t, kp, anchor, ns, 0, 100000)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "missing-head"), "%+v", res.Findings)
}

// hidingAnchor answers FirstRootAtOrAfter with a fixed root, as an index does
// when it hides the real first root after the window.
type hidingAnchor struct {
	*fakeAnchorClient
	start string
}

func (h *hidingAnchor) FirstRootAtOrAfter(ctx context.Context, partition int, ts int64) (*EnumeratedRoot, error) {
	for _, r := range h.windows[partition] {
		if r.RootID == h.start {
			r := r
			return &r, nil
		}
	}
	return nil, nil
}

// Two roots beyond the window that share a notary_ts_to break the chain rule that
// notary_ts_to strictly increases, even though the hash link between them is
// intact. The walk reaches them because the listing hid the earlier one.
func TestTrailingEdgeEqualTimestampIsChainFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	var prevID string
	var prevHash []byte
	for i, ts := range []int64{1000, 2000, 3000, 3000} { // r3 and r4 tie
		id := "r" + string(rune('1'+i))
		b := buildBatch(t, kp, 0, 1, int64(2*i), 2, ts, prevID, prevHash)
		anchor.windows[0] = append(anchor.windows[0], rootAs(id, b.root))
		ns.leaves[id] = b.leaves
		prevID, prevHash = id, b.root.hash()
	}
	anchor.setChainedHead(t, kp, 0, &AnchorPointer{RootID: "r4", ToSeq: 7, NotaryTsTo: 3000}, "r3", anchor.windows[0][2].Root.GetRootHash())
	h := &hidingAnchor{fakeAnchorClient: anchor, start: "r4"}

	res, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 2500,
		Anchor: h, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	var found bool
	for _, f := range res.Findings {
		found = found || (f.Kind == KindChain && f.RootID == "r4" && strings.Contains(f.Detail, "not strictly increasing"))
	}
	assert.True(t, found, "%+v", res.Findings)
}

// Two roots that name each other as predecessor cannot both have a lower
// notary_ts_to than the other, so the walk reports the order violation as a
// chain finding (the links are signed, so this is a finding, not an error)
// before it could loop.
func TestTrailingEdgeWalkCycleIsChainFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	y := buildSignedRoot(t, kp, []byte("hash-y"), 0, 1, 1, 0, 0, 4000, "x", []byte("hash-x"))
	x := buildSignedRoot(t, kp, []byte("hash-x"), 0, 1, 1, 1, 1, 5000, "y", []byte("hash-y"))
	anchor.windows[0] = []EnumeratedRoot{rootAs("y", y), rootAs("x", x)}
	anchor.setChainedHead(t, kp, 0, &AnchorPointer{RootID: "x", ToSeq: 1, NotaryTsTo: 5000}, "y", []byte("hash-y"))

	res := runTrailing(t, kp, anchor, ns, 0, 2500)
	assert.Equal(t, 2, res.ExitCode)
	var found bool
	for _, f := range res.Findings {
		found = found || (f.Kind == KindChain && strings.Contains(f.Detail, "not strictly increasing"))
	}
	assert.True(t, found, "%+v", res.Findings)
}

// A partition with no roots and no head, on an anchor with no partition 0 head
// either, has no attested partition_count to say whether it should exist: the
// scan fails closed instead of calling the empty anchor clean.
func TestTrailingEdgeMissingHeadNoRootsFailsClosed(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor, ns := newFakeAnchorClient(), newFakeNotaryServer(t)
	_, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 3500,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.Error(t, err)
}

// ambiguousHeadAnchor reports ErrAmbiguousRoot for one root id, as the S3
// tier does when a second key for the same root-id has been planted.
type ambiguousHeadAnchor struct {
	*fakeAnchorClient
	id string
}

func (a *ambiguousHeadAnchor) FetchRoot(ctx context.Context, p int, id string) (*EnumeratedRoot, error) {
	if id == a.id {
		return nil, fmt.Errorf("fetch-root: %w: root id %q matches 2 keys", ErrAmbiguousRoot, id)
	}
	return a.fakeAnchorClient.FetchRoot(ctx, p, id)
}

func tamperCfg(kp testKeyPair, anchor AnchorClient, ns *fakeNotaryServer) Config {
	return Config{Partitions: []int{0}, FromTS: 0, ToTS: 10000, Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring}
}

func TestScanAmbiguousHeadRootIsChainFindingNotError(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	var found bool
	for _, f := range findingsOfKind(res, "chain") {
		found = found || assert.Contains(t, f.Detail, "ambiguous")
	}
	assert.True(t, found, "findings: %+v", res.Findings)
}

func TestScanAmbiguousHeadRootAllPartitionsIsFindingNotError(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	cfg.Partitions = nil
	cfg.AllPartitions = true
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.NotEmpty(t, findingsOfKind(res, "chain"))
}

func TestScanAmbiguousHeadRootOnTrailingEdgeIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// Window ends before the head; the listing names the head root as the
	// first root after the window, so it is the walk's start.
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 4, NotaryTsTo: 2000}
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	cfg.ToTS = 1500
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
}

func TestScanHeadRootSignedForOtherPartitionIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// A genuine, signed root of partition 1 whose to_seq/notary_ts_to match
	// the partition-0 pointer.
	root := buildSignedRoot(t, kp, kp.placeholder(), 1, 2, 1, 4, 4, 2000, "", nil)
	anchor.extraRoots["p1-root"] = rootAs("p1-root", root)
	anchor.heads[0] = &AnchorPointer{RootID: "p1-root", ToSeq: 4, NotaryTsTo: 2000}
	res, err := Scan(context.Background(), tamperCfg(kp, anchor, ns))
	require.NoError(t, err)
	var found bool
	for _, f := range findingsOfKind(res, "anchor-head") {
		found = found || assert.Contains(t, f.Detail, "signed partition")
	}
	assert.True(t, found, "findings: %+v", res.Findings)
}

func TestScanInWindowRootKeyTimestampMismatchIsListingMismatch(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	// root-1 was listed under a key whose timestamp is not its signed one.
	anchor.windows[0][1].Key, anchor.windows[0][1].KeyTS, anchor.windows[0][1].HasKeyTS = "roots/0/x", 5, true
	res, err := Scan(context.Background(), tamperCfg(kp, anchor, ns))
	require.NoError(t, err)
	lm := findingsOfKind(res, "listing-mismatch")
	require.NotEmpty(t, lm, "findings: %+v", res.Findings)
	assert.Contains(t, lm[0].Detail, "object key timestamp")
}

func TestScanTrailingEdgeRootKeyTimestampMismatchIsListingMismatch(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	anchor.heads[0] = &AnchorPointer{RootID: "root-1", ToSeq: 4, NotaryTsTo: 2000}
	forced := anchor.windows[0][1]
	forced.KeyTS, forced.HasKeyTS = 1200, true // signed ts is 2000
	anchor.indexForce = map[int]*EnumeratedRoot{0: &forced}
	cfg := tamperCfg(kp, anchor, ns)
	cfg.ToTS = 1500
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	lm := findingsOfKind(res, "listing-mismatch")
	require.NotEmpty(t, lm, "findings: %+v", res.Findings)
	assert.Contains(t, lm[0].Detail, "object key timestamp")
}

// A deleted head is one condition, so it is one finding even when the trailing
// edge (a root after the window) and the in-window check both see it.
func TestTrailingEdgeMissingHeadIsReportedOnce(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	delete(anchor.heads, 0)
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 1, len(findingsOfKind(res, "missing-head")), "%+v", res.Findings)
}

// Deleting the head pointer is reported, but must not also hide roots withheld
// from the end of the window: the walk still runs from the first listed root
// after the window.
func TestTrailingEdgeMissingHeadStillDetectsHiddenTailRoots(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	delete(anchor.heads, 0)
	anchor.indexHidden["r3"] = true
	anchor.indexHidden["r2"] = true
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "missing-head"), "%+v", res.Findings)
	assert.True(t, hasKind(res, "tail-truncation"), "%+v", res.Findings)
}

// An unusable head is reported once, as a malformed pointer (not as a missing
// one), and likewise must not hide withheld tail roots.
func TestTrailingEdgeMalformedHeadStillDetectsHiddenTailRoots(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	anchor.headErr[0] = malformedHead(0)
	anchor.indexHidden["r3"] = true
	anchor.indexHidden["r2"] = true
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "anchor-head"), "%+v", res.Findings)
	assert.False(t, hasKind(res, "missing-head"), "%+v", res.Findings)
	assert.True(t, hasKind(res, "tail-truncation"), "%+v", res.Findings)
}

// headAt points partition 0's head at the already-listed root idx, as the
// pointer a lagging or rolled-back anchor would carry.
func headAt(t *testing.T, anchor *fakeAnchorClient, idx int) {
	t.Helper()
	r := anchor.windows[0][idx]
	_, toSeq, _ := coveredRange(r.Root)
	anchor.heads[0] = &AnchorPointer{RootID: r.RootID, ToSeq: toSeq, NotaryTsTo: r.Root.GetNotaryTsTo()}
}

// The head sits inside the window, behind roots the listing hides, and a later
// root is listed: the walk from that root must notice the hidden roots even
// though the head claims the partition ends inside the window.
func TestTrailingEdgeHeadInsideWindowHiddenRootsAfterHeadIsTailTruncation(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	headAt(t, anchor, 1) // r2
	anchor.indexHidden["r3"] = true
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "tail-truncation"), "%+v", res.Findings)
}

// A pointer rolled back before the window and the window's roots hidden, with a
// later root still listed: partition-coverage, not idle.
func TestTrailingEdgeHeadRolledBackBeforeWindowRootsHiddenIsPartitionCoverage(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	headAt(t, anchor, 0) // r1, before FromTS
	anchor.indexHidden["r2"] = true
	anchor.indexHidden["r3"] = true
	res := runTrailing(t, kp, anchor, ns, 1500, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "partition-coverage"), "%+v", res.Findings)
}

// A lagging head: the head lags the index (it names r1 while r2, r3 and later
// roots exist and are listed). That is ordinary and must never be a finding.
func TestTrailingEdgeLaggingHeadHealthyIsClean(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	headAt(t, anchor, 0) // older than the last enumerated root, r3
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	// And with the head before the window entirely.
	res = runTrailing(t, kp, anchor, ns, 1500, 3500)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
}

// No root at or after the window's end: nothing to walk from, so clean.
func TestTrailingEdgeNoRootAtOrAfterWindowEndIsClean(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	delete(anchor.extraRoots, "root-later")
	headAt(t, anchor, 3) // r4, the true latest root
	res := runTrailing(t, kp, anchor, ns, 0, 5000)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	// A lagging head with nothing listed at or after the end is clean too.
	headAt(t, anchor, 1)
	res = runTrailing(t, kp, anchor, ns, 0, 5000)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
}

// The listing returns nothing after the window, but the head is at or after
// its end: the head's root is the fallback walk start and exposes hidden roots.
func TestTrailingEdgeHeadFallbackWhenListingHidesLaterRoots(t *testing.T) {
	kp, anchor, ns := historicalChain(t)
	anchor.indexHidden["r3"] = true
	anchor.indexHidden["r4"] = true
	anchor.indexHidden["root-later"] = true
	res := runTrailing(t, kp, anchor, ns, 0, 3500)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, "tail-truncation"), "%+v", res.Findings)
}

// The trailing-edge walk's notes go through addNote: a note raised twice (as on
// a resume) is kept once, and the per-partition cap applies.
func TestTrailingEdgeNotesUseAddNoteDedupAndCap(t *testing.T) {
	kp, anchor, _ := setupClean(t)
	withRootRetention(t, kp, anchor, 1, map[string]interface{}{"mode": "relative", "P": "P1D"})
	anchor.proofOverride = map[string]AnchorProofResult{"root-1": wormExpiredProof}
	cfg := Config{FromTS: 0, ToTS: 1500, Anchor: anchor, NotaryPubKey: kp.ring, TrustedNowMs: 10_000_000_000}

	ps := &partitionScan{partition: 0}
	for i := 0; i < 3; i++ {
		last := anchor.windows[0][0]
		f, err := checkTrailingEdge(context.Background(), cfg, 0, &last, anchor.heads[0], ps.addNote)
		require.NoError(t, err)
		assert.Empty(t, f)
	}
	require.Len(t, ps.notes, 1, "the same note is kept once")
	assert.Contains(t, ps.notes[0], "trailing-edge")
	assert.Contains(t, ps.notes[0], "WORM expired")
}

// The hop bound belongs to the anchor, because what a hop costs does: a
// listing of the whole prefix on S3, one verified read on immudb. A bound
// that is right for S3 would turn an honest, lagging immudb index into a false
// listing-mismatch finding.
func TestMaxTrailingWalkStepsIsPerBackend(t *testing.T) {
	t.Parallel()
	s3Limit := (&S3Client{}).MaxTrailingWalkSteps()
	immudbLimit := (&ImmudbClient{}).MaxTrailingWalkSteps()
	assert.Equal(t, 100, s3Limit)
	assert.Equal(t, 1000, immudbLimit)
	assert.Greater(t, immudbLimit, s3Limit, "immudb hops are cheap; its bound must not be the S3 one")
}

func TestTrailingEdgeWalkLimitComesFromTheAnchor(t *testing.T) {
	// The index hides r2 and r3, so from the window [0,1500) (just r1) the walk
	// starts at r4 and needs two more hops to reach r1.
	build := func(limit int) Result {
		kp, anchor, ns := historicalChain(t)
		anchor.indexHidden["r2"] = true
		anchor.indexHidden["r3"] = true
		anchor.trailingWalkSteps = limit
		return runTrailing(t, kp, anchor, ns, 0, 1500)
	}

	res := build(1)
	assert.Equal(t, 2, res.ExitCode, "a limit of one hop cannot reach r1")
	assert.True(t, hasKind(res, "listing-mismatch"), "%+v", res.Findings)

	res = build(100)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
}
