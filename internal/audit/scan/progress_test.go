//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProgressNilIsSafe(t *testing.T) {
	var p *Progress
	p.setPhase(0, PhaseRoots)
	p.finding(Finding{})
	p.reset([]int{0})
	assert.Equal(t, ProgressSnapshot{}, p.Snapshot())
}

func TestProgressFractionAndETA(t *testing.T) {
	p := NewProgress(1000, 2000)
	base := time.Now()
	p.started = base
	p.now = func() time.Time { return base.Add(10 * time.Second) }

	assert.False(t, p.Snapshot().ETAKnown, "no position yet: ETA unknown")

	p.part(0)
	p.part(1)
	p.rootPassFinished(0)
	p.rootPassFinished(1)
	p.leafRootDone(0, 1500) // partition 0 half way through the leaf pass
	s := p.Snapshot()
	require.Len(t, s.Partitions, 2)
	assert.InDelta(t, 0.25+0.75*0.5, s.Partitions[0].Fraction, 1e-9)
	assert.InDelta(t, 0.25, s.Partitions[1].Fraction, 1e-9)
	assert.InDelta(t, (0.625+0.25)/2, s.Fraction, 1e-9)
	require.True(t, s.ETAKnown)
	want := time.Duration(float64(10*time.Second) * (1 - s.Fraction) / s.Fraction)
	assert.Equal(t, want, s.ETA)

	p.partitionDone(0)
	p.partitionDone(1)
	s = p.Snapshot()
	assert.Equal(t, 2, s.PartitionsDone)
	assert.Equal(t, 1.0, s.Fraction)
	assert.True(t, s.ETAKnown)
	assert.Zero(t, s.ETA)
}

func TestProgressRecentFindingsBounded(t *testing.T) {
	p := NewProgress(0, 10)
	for i := 0; i < recentFindingsKept+5; i++ {
		p.finding(Finding{Kind: "chain", Partition: 0, Detail: string(rune('a' + i))})
	}
	s := p.Snapshot()
	assert.Equal(t, int64(recentFindingsKept+5), s.Findings)
	require.Len(t, s.RecentFindings, recentFindingsKept)
	assert.Equal(t, string(rune('a'+recentFindingsKept+4)), s.RecentFindings[recentFindingsKept-1].Detail, "newest last")
}

func TestScanReportsProgress(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 2)
	cfg := allPartitionsCfg(kp, anchor, ns)
	cfg.Progress = NewProgress(cfg.FromTS, cfg.ToTS)
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode, "%+v", res.Findings)

	s := cfg.Progress.Snapshot()
	assert.Len(t, s.Partitions, 2)
	assert.Equal(t, 2, s.PartitionsDone)
	assert.Equal(t, 1.0, s.Fraction)
	assert.Equal(t, int64(res.RootsWalked), s.RootsTotal)
	assert.Equal(t, s.RootsTotal, s.RootsDone)
	assert.Equal(t, int64(res.LeavesCensused), s.RecordsCensused)
	assert.Equal(t, int64(0), s.Findings)
}

func TestScanProgressCountsFindingsAndResetsOnWiden(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t)
	addPartition1(t, kp, anchor, ns, 3) // widens to 0..2; partition 2 was dropped
	cfg := allPartitionsCfg(kp, anchor, ns)
	cfg.Progress = NewProgress(cfg.FromTS, cfg.ToTS)
	res, err := Scan(context.Background(), cfg)
	require.NoError(t, err)

	s := cfg.Progress.Snapshot()
	assert.Len(t, s.Partitions, 3, "progress is reset to the widened set")
	assert.Equal(t, int64(res.FindingsTotal), s.Findings, "no finding counted twice across the re-run")
	assert.Equal(t, s.PartitionsDone, 3)
}

// Partitions queued behind the concurrency limit count toward the overall
// fraction from the start, so progress and ETA are not inflated.
func TestProgressRegisterCountsQueuedPartitions(t *testing.T) {
	p := NewProgress(1000, 2000)
	p.register([]int{0, 1, 2, 3})
	require.Len(t, p.Snapshot().Partitions, 4)
	p.rootPassFinished(0)
	p.rootPassFinished(0)
	assert.Less(t, p.Snapshot().Fraction, 0.25, "one of four partitions started: well under a quarter")

	var nilP *Progress
	nilP.register([]int{0}) // nil-safe
}
