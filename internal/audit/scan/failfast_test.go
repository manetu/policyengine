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
)

// failingSink fails every WriteFinding.
type failingSink struct{ writes int }

func (s *failingSink) WriteFinding(Finding) error { s.writes++; return errors.New("disk full") }
func (s *failingSink) Reset() error               { return nil }

// A findings-sink write error aborts the scan with an error, never a result.
func TestScanSinkErrorAbortsScan(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	sink := &failingSink{}
	cfg.FindingSink = sink
	res, err := Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writing findings")
	assert.Contains(t, err.Error(), "disk full")
	assert.Equal(t, 1, sink.writes, "the sink is not written again after it failed")
	// The finding that could not be written is still a finding: the Result
	// carries it so the caller exits 2, not 3.
	assert.True(t, res.Aborted)
	assert.False(t, res.StoppedEarly)
	assert.Equal(t, 2, res.ExitCode)
	assert.GreaterOrEqual(t, res.FindingsTotal, 1)
	assert.NotEmpty(t, res.FindingsByKind)
}

// The same holds in all-partitions mode, which runs the scan through a
// different entry path.
func TestScanSinkErrorAllPartitionsKeepsFindings(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	cfg.Partitions, cfg.AllPartitions = nil, true
	cfg.FindingSink = &failingSink{}
	res, err := Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.True(t, res.Aborted)
	assert.Equal(t, 2, res.ExitCode)
	assert.GreaterOrEqual(t, res.FindingsTotal, 1)
}

// A sink that fails with no finding raised (a clean scan never writes) has no
// findings to keep, so there is no verdict beyond the error.
func TestScanCleanScanNeverTouchesSink(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	sink := &failingSink{}
	cfg := tamperCfg(kp, anchor, ns)
	cfg.FindingSink = sink
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 0, sink.writes)
	assert.Equal(t, 0, res.ExitCode)
}

// FailFast stops at the first finding with a partial, exit-2 result.
func TestScanFailFastStopsAtFirstFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	cfg.FailFast = true
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, res.StoppedEarly)
	assert.GreaterOrEqual(t, res.FindingsTotal, 1)
	assert.NotEmpty(t, res.Findings)
}

// Without FailFast the same scan runs to the end and is not marked partial.
func TestScanWithoutFailFastRunsToEnd(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.False(t, res.StoppedEarly)
}

// FailFast on a clean scan changes nothing.
func TestScanFailFastCleanScanIsClean(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, anchor, ns)
	cfg.FailFast = true
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	assert.False(t, res.StoppedEarly)
}

// A caller's own cancellation is still an error, even with FailFast set.
func TestScanFailFastCallerCancelIsStillAnError(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, anchor, ns)
	cfg.FailFast = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Scan(ctx, cfg)
	require.Error(t, err)
}

// A checkpoint written against one target must not resume against another.
func TestCompareFingerprintsRefusesDifferentTarget(t *testing.T) {
	base := checkpointFingerprint{FromTS: 0, ToTS: 10, AnchorTier: "s3", Target: "aaa"}
	require.NoError(t, compareFingerprints(base, base))
	other := base
	other.Target = "bbb"
	err := compareFingerprints(base, other)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "different target")
}

// A root whose existence stream ends early (the scan was cancelled mid-root)
// must not be reported as verified.
func TestVerifyRootLeavesFailsWhenStreamEndsEarly(t *testing.T) {
	stream := make(chan chunkRows)
	close(stream)
	f := &rootFetch{
		densityOK: true,
		leaves:    []LeafRow{{}},
		lg:        leafGroups{ids: []string{"a", "b"}},
		stream:    stream,
	}
	err := verifyRootLeaves(Config{}, 0, &partitionScan{}, EnumeratedRoot{RootID: "r"}, f)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestAddNoteIsBounded(t *testing.T) {
	ps := &partitionScan{partition: 3}
	for i := 0; i < 1000; i++ {
		ps.addNote(fmt.Sprintf("n%d", i))
	}
	require.Len(t, ps.notes, maxNotesPerPartition+1)
	assert.Contains(t, ps.notes[maxNotesPerPartition], "suppressed")
}

func TestAddNoteDropsDuplicates(t *testing.T) {
	ps := &partitionScan{partition: 3}
	ps.addNote("n")
	ps.addNote("n")
	assert.Equal(t, []string{"n"}, ps.notes)
}

// A finding raised before a later infrastructure failure is never lost: Scan
// returns the partial result (exit 2, Aborted) alongside the error.
func TestScanErrorAfterFindingKeepsFindings(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, &ambiguousHeadAnchor{fakeAnchorClient: anchor, id: "root-1"}, ns)
	cfg.Partitions = []int{0, 1}
	cfg.Concurrency = 1 // partition 0 (the finding) completes before partition 1 fails
	anchor.enumerateErr[1] = errors.New("anchor unreachable")

	res, err := Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "anchor unreachable")
	assert.True(t, res.Aborted)
	assert.False(t, res.StoppedEarly)
	assert.Equal(t, 2, res.ExitCode)
	assert.GreaterOrEqual(t, res.FindingsTotal, 1)
	assert.NotEmpty(t, res.Findings)
}

// With no finding raised, an infrastructure failure stays a bare error.
func TestScanErrorWithoutFindingsHasNoResult(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, anchor, ns)
	cfg.Partitions = []int{0, 1}
	cfg.Concurrency = 1
	anchor.enumerateErr[1] = errors.New("anchor unreachable")

	res, err := Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.False(t, res.Aborted)
	assert.Equal(t, 0, res.FindingsTotal)
}

// A long run of heartbeat roots behind a single data root must not pile up in
// the leaf pipeline: the queue stays bounded and the verified frontier keeps
// advancing, so memory and the work redone after an interrupt do not grow with
// the number of idle heartbeats.
func TestLeafPipelineBoundsQueuedHeartbeats(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, anchor, ns)
	ps := &partitionScan{partition: 0, col: newFindingCollector(nil, 0), level: lvlBase}
	lp := newLeafPipeline(context.Background(), cfg, 0, ps)

	data := anchor.windows[0][0]
	require.NoError(t, lp.submit(data, frontier{boundary: Boundary{RootID: data.RootID}}))

	const heartbeats = 10 * maxQueuedHeartbeats
	var peak int
	for i := 0; i < heartbeats; i++ {
		id := fmt.Sprintf("hb-%d", i)
		require.NoError(t, lp.submitDone(frontier{boundary: Boundary{RootID: id}}))
		if len(lp.queue) > peak {
			peak = len(lp.queue)
		}
	}
	assert.LessOrEqual(t, peak, maxQueuedHeartbeats+1, "heartbeat entries must not accumulate behind a data root")
	require.NotNil(t, ps.front, "the data root was verified, so the frontier advanced past it")

	require.NoError(t, lp.drain())
	require.NotNil(t, ps.front)
	assert.Equal(t, fmt.Sprintf("hb-%d", heartbeats-1), ps.front.boundary.RootID)
	assert.Empty(t, lp.queue)
	assert.Equal(t, 0, ps.col.count(), "a clean data root and heartbeats raise no findings")
}

// A response over the memory-derived cap is an error that says how to raise
// it, never a finding: the verdict must not depend on tuning flags.
func TestFetchRootLeavesOverMemoryCapIsActionableError(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, anchor, ns)
	cfg.limits = memoryLimits{leavesBody: 8, existenceBody: 1 << 20}
	f := fetchRootLeaves(context.Background(), cfg, 0, anchor.windows[0][0], 500)
	require.Error(t, f.err)
	assert.ErrorIs(t, f.err, errBodyTooLarge)
	assert.Contains(t, f.err.Error(), "--max-memory")
	assert.Nil(t, f.stream)

	cfg.limits = memoryLimits{leavesBody: 1 << 20, existenceBody: 8}
	f = fetchRootLeaves(context.Background(), cfg, 0, anchor.windows[0][0], 500)
	require.NoError(t, f.err)
	require.NotNil(t, f.stream)
	defer f.release()
	c := <-f.stream
	require.Error(t, c.err)
	assert.ErrorIs(t, c.err, errBodyTooLarge)
	assert.Contains(t, c.err.Error(), "--max-memory")
}

// End to end: a response over the budget-derived cap stops the scan with an
// error naming --max-memory; the same data under the default budget is judged
// normally (here, a finding). The cap changes whether a scan can finish, never
// what a finished scan concludes.
func TestScanMemoryBudgetIsAnErrorNeverAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	id := ns.leaves["root-0"][0].ID
	ns.content[id] = strings.Repeat("A", 5<<20) // above the 4 MiB floor, below the line cap

	cfg := tamperCfg(kp, anchor, ns)
	cfg.MaxMemoryBytes = 1 // as small as it goes: the floors apply
	res, err := Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.ErrorIs(t, err, errBodyTooLarge)
	assert.Contains(t, err.Error(), "--max-memory")
	assert.Zero(t, res.FindingsTotal, "a size cap is not a finding")

	cfg = tamperCfg(kp, anchor, ns)
	res, err = Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode, "under the default budget the padded record is a finding")
	assert.NotEmpty(t, findingsOfKind(res, "record-content"), "%+v", res.Findings)
}
