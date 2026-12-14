//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProgressRestoredSeedsCountersFromCheckpoint(t *testing.T) {
	p := NewProgress(1000, 2000)
	p.restored(0, PartitionCheckpoint{
		Partition: 0, RootsWalked: 4, LeavesCensused: 10, RecordsContentVerified: 7, FindingsTotal: 3,
		Boundary: &Boundary{NotaryTsTo: 1500},
	})
	p.restored(1, PartitionCheckpoint{Partition: 1, RootsWalked: 1}) // no boundary

	s := p.Snapshot()
	require.Len(t, s.Partitions, 2)
	p0 := s.Partitions[0]
	assert.EqualValues(t, 4, p0.RootsTotal)
	assert.EqualValues(t, 4, p0.RootsDone)
	assert.EqualValues(t, 10, p0.RecordsCensused)
	assert.EqualValues(t, 7, p0.RecordsVerified)
	assert.EqualValues(t, 3, p0.Findings)
	assert.EqualValues(t, 1500, p0.NotaryTsTo)
	assert.EqualValues(t, 3, s.Findings, "restored findings count toward the total")
	assert.Zero(t, s.Partitions[1].NotaryTsTo)
	assert.EqualValues(t, 1, s.Partitions[1].RootsDone)

	var nilp *Progress
	nilp.restored(0, PartitionCheckpoint{RootsWalked: 1})
	nilp.heartbeatRootDone(0)
}

func TestProgressHeartbeatRootDoneCountsAsDone(t *testing.T) {
	p := NewProgress(0, 100)
	p.rootDiscovered(0)
	p.rootDiscovered(0)
	p.heartbeatRootDone(0)
	s := p.Snapshot()
	assert.EqualValues(t, 2, s.RootsTotal)
	assert.EqualValues(t, 1, s.RootsDone)
}

func TestProgressWindowFractionBounds(t *testing.T) {
	p := NewProgress(1000, 2000)
	assert.Equal(t, 0.0, p.windowFraction(1000))
	assert.Equal(t, 0.0, p.windowFraction(0))
	assert.Equal(t, 1.0, p.windowFraction(2000))
	assert.Equal(t, 1.0, p.windowFraction(9999))
	assert.InDelta(t, 0.25, p.windowFraction(1250), 1e-9)

	empty := NewProgress(500, 500)
	assert.Equal(t, 0.0, empty.windowFraction(600), "an empty window has no position")
	inverted := NewProgress(900, 100)
	assert.Equal(t, 0.0, inverted.windowFraction(500))
}
