//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultConcurrencyIsBounded(t *testing.T) {
	limit := 2 * runtime.GOMAXPROCS(0)
	assert.Equal(t, 1, defaultConcurrency(1))
	assert.Equal(t, 1, defaultConcurrency(0))
	assert.Equal(t, limit, defaultConcurrency(limit*10))
	if limit > 1 {
		assert.Equal(t, limit-1, defaultConcurrency(limit-1))
	}
}

func TestScanRootConcurrencyDoesNotChangeResult(t *testing.T) {
	var base *Result
	for _, k := range []int{0, 1, 2, 8} {
		kp, anchor, ns := setupTwoPartitions(t)
		addPartition1(t, kp, anchor, ns, 2)
		cfg := allPartitionsCfg(kp, anchor, ns)
		cfg.RootConcurrency = k
		res, err := Scan(context.Background(), cfg)
		require.NoError(t, err)
		assert.Equal(t, 0, res.ExitCode, "k=%d: %+v", k, res.Findings)
		if base == nil {
			base = &res
			continue
		}
		assert.Equal(t, base.LeavesCensused, res.LeavesCensused, "k=%d", k)
		assert.Equal(t, base.RootsWalked, res.RootsWalked, "k=%d", k)
	}
}

// settledGoroutines waits for the goroutine count to stop above want (the
// scheduler needs a moment to retire exiting goroutines) and returns the last
// count seen. It polls in the calling goroutine on purpose: assert.Eventually
// evaluates its condition on goroutines of its own, which would add to the very
// count being measured.
func settledGoroutines(want int) int {
	deadline := time.Now().Add(5 * time.Second)
	n := runtime.NumGoroutine()
	for n > want && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		n = runtime.NumGoroutine()
	}
	return n
}

// stableGoroutines returns the goroutine count once it has not changed for
// several consecutive samples.
func stableGoroutines() int {
	prev, same := -1, 0
	for deadline := time.Now().Add(5 * time.Second); same < 5 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		n := runtime.NumGoroutine()
		if n == prev {
			same++
		} else {
			prev, same = n, 0
		}
	}
	return prev
}

// An error that ends the scan while leaf prefetches are in flight must not
// leave their goroutines running.
func TestScanEarlyErrorDoesNotLeakLeafPipelineGoroutines(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	run := func() {
		cfg := ckConfig(kp, &failingAnchor{fakeAnchorClient: anchor, at: "c-5"}, ns, nil)
		cfg.RootConcurrency = 4
		_, err := Scan(context.Background(), cfg)
		require.Error(t, err)
	}
	// Warm up lazily started runtime and HTTP-transport goroutines, then take
	// the baseline with the notary's idle keep-alive connections closed.
	run()
	ns.Client().CloseIdleConnections()
	base := stableGoroutines()

	for i := 0; i < 5; i++ {
		run()
	}
	ns.Client().CloseIdleConnections()
	assert.LessOrEqual(t, settledGoroutines(base), base, "goroutines left running after an early error in the leaf pipeline")
}
