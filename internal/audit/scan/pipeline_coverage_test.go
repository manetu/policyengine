//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingCheckpointScan returns a partitionScan whose checkpoint is due on every
// call and fails every write.
func failingCheckpointScan(t *testing.T) *partitionScan {
	t.Helper()
	ck, err := NewCheckpoint(CheckpointOptions{
		Path: filepath.Join(t.TempDir(), "ck.json"), Interval: time.Nanosecond, Now: tickClock(time.Second),
	})
	require.NoError(t, err)
	require.NoError(t, ck.begin(checkpointFingerprint{ToTS: 10}))
	ck.syncFindings = func() error { return errors.New("sync failed") }
	return &partitionScan{ck: ck}
}

func TestSubmitDoneSurfacesCheckpointWriteFailure(t *testing.T) {
	lp := &leafPipeline{ctx: context.Background(), ps: failingCheckpointScan(t), k: 1}
	err := lp.submitDone(frontier{})
	require.ErrorContains(t, err, "sync failed")
}

func TestSubmitDoneBoundsHeartbeatsBehindADataRoot(t *testing.T) {
	ctx := context.Background()
	ps := &partitionScan{}
	lp := &leafPipeline{ctx: ctx, ps: ps, k: 1}

	// A data root whose fetch has already failed heads the queue.
	ch := make(chan *rootFetch, 1)
	ch <- &rootFetch{err: errors.New("fetch failed")}
	lp.queue = append(lp.queue, pendingLeafRoot{root: EnumeratedRoot{RootID: "data"}, fetch: ch})
	lp.inflight = 1

	// Up to the bound the heartbeats just wait behind it.
	for i := 0; i < maxQueuedHeartbeats; i++ {
		require.NoError(t, lp.submitDone(frontier{}))
	}
	assert.Len(t, lp.queue, maxQueuedHeartbeats+1)

	// One more forces the oldest data root to be verified now; its failure ends
	// the pass.
	err := lp.submitDone(frontier{})
	require.ErrorContains(t, err, "fetch failed")
}

func TestSubmitDoneBoundReleasesHeartbeatsWhenDataRootVerifies(t *testing.T) {
	ps := &partitionScan{}
	lp := &leafPipeline{ctx: context.Background(), ps: ps, k: 1}

	ch := make(chan *rootFetch, 1)
	ch <- &rootFetch{densityOK: true}
	lp.queue = append(lp.queue, pendingLeafRoot{root: EnumeratedRoot{RootID: "data"}, fetch: ch})
	lp.inflight = 1

	for i := 0; i < maxQueuedHeartbeats+1; i++ {
		require.NoError(t, lp.submitDone(frontier{}))
	}
	assert.Empty(t, lp.queue, "verifying the data root released every heartbeat behind it")
	assert.Zero(t, lp.inflight)
	require.NotNil(t, ps.front)
}
