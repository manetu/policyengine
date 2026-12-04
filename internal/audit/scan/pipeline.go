//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

// This file implements steps 7 and 8, data flow: fetching each root's leaves
// and record-existence replies ahead of the in-order verification, within the
// memory budget.
// See doc.go for the map of steps to files.

import (
	"bytes"
	"context"
	"fmt"
)

// DefaultRootConcurrency is how many roots per partition are prefetched when
// Config.RootConcurrency is unset.
const DefaultRootConcurrency = 4

// existenceChunkBuffer is how many fetched record-existence chunks may wait
// for verification per root. Chunks stream through a bounded channel instead
// of being collected whole, so memory per root stays at a few chunks
// (batchSize records each) however many leaves the root has.
const existenceChunkBuffer = 2

// chunkRows is one record-existence response, or the error fetching it.
type chunkRows struct {
	chunk []string
	rows  []RecordExistenceRow
	err   error
}

// rootFetch is the network half of steps 7-8 for one root: its /leaves
// response and, when the batch density check passes, a stream of
// record-existence chunks. The leaves are fetched ahead of verification and
// the chunks are produced just ahead of it; verification stays in order.
type rootFetch struct {
	leaves     []LeafRow
	densityOK  bool
	densityMsg string // detail for the batch-density finding when !densityOK
	lg         leafGroups
	stream     chan chunkRows // nil when there is nothing to verify
	stop       context.CancelFunc
	err        error
}

// release stops the chunk producer; safe to call more than once.
func (f *rootFetch) release() {
	if f != nil && f.stop != nil {
		f.stop()
	}
}

// fetchRootLeaves fetches the leaves, recomputes the batch's Merkle root
// against the anchored root hash (density), and, if that holds, fetches the
// record-existence rows. It touches no shared scan state.
//
// Spec: audit-integrity-spec, "Completeness scan", step 7 (batch density; fetch).
func fetchRootLeaves(ctx context.Context, cfg Config, partition int, root EnumeratedRoot, batchSize int) *rootFetch {
	f := &rootFetch{}
	leaves, err := cfg.Notary.leavesLimited(ctx, root.RootID, cfg.limits.leaves())
	if err != nil {
		f.err = fmt.Errorf("scan: partition %d: leaves fetch failed for root %q: %w", partition, root.RootID, memoryHint(err, "/leaves response", cfg.limits.leaves()))
		return f
	}
	f.leaves = leaves

	recomputed, err := recomputeBatchRoot(root.Root, leaves)
	f.densityOK = err == nil && bytes.Equal(recomputed, root.Root.GetRootHash())
	if !f.densityOK {
		f.densityMsg = "recomputed Merkle root from /leaves does not match the anchor-fetched root_hash -- a leaf was deleted from or added to the notary's leaf list"
		if err != nil {
			f.densityMsg = "batch density recompute failed: " + err.Error()
		}
		return f // step 8 is meaningless against a leaf set we already know is wrong
	}
	if len(leaves) == 0 {
		return f
	}

	f.lg = groupLeavesByID(leaves)
	cctx, cancel := context.WithCancel(ctx)
	f.stop = cancel
	f.stream = make(chan chunkRows, existenceChunkBuffer)
	go func() {
		defer close(f.stream)
		// Runs before the close above: a crash reaches the consumer as the
		// chunk error that ends the scan, instead of killing the process.
		defer func() {
			if r := recover(); r != nil {
				select {
				case f.stream <- chunkRows{err: panicError(fmt.Sprintf("the record-existence fetch for root %q", root.RootID), r)}:
				case <-cctx.Done():
				}
			}
		}()
		for start := 0; start < len(f.lg.ids); start += batchSize {
			end := start + batchSize
			if end > len(f.lg.ids) {
				end = len(f.lg.ids)
			}
			chunk := f.lg.ids[start:end]
			rows, err := cfg.Notary.recordExistenceLimited(cctx, chunk, cfg.SkipContent, cfg.limits.existence())
			if err != nil {
				err = fmt.Errorf("scan: partition %d: record-existence fetch failed for root %q: %w", partition, root.RootID, memoryHint(err, "record-existence response", cfg.limits.existence()))
				select {
				case f.stream <- chunkRows{err: err}:
				case <-cctx.Done():
				}
				return
			}
			select {
			case f.stream <- chunkRows{chunk: chunk, rows: rows}:
			case <-cctx.Done():
				return
			}
		}
	}()
	return f
}

// leafPipeline runs steps 7-8 over the non-heartbeat roots the scan submits, in
// order, while prefetching the network responses of up to cfg.RootConcurrency
// roots ahead. Findings and errors surface in root order exactly as a
// sequential run would produce; only the roots in flight are held.
type leafPipeline struct {
	ctx       context.Context
	cfg       Config
	partition int
	ps        *partitionScan
	batchSize int
	k         int
	queue     []pendingLeafRoot
	inflight  int // queue entries that carry a fetch
}

// pendingLeafRoot is a root awaiting verification, with the root-level state
// to checkpoint once it is verified. A done entry (a heartbeat) has no fetch.
type pendingLeafRoot struct {
	root  EnumeratedRoot
	fetch chan *rootFetch
	snap  frontier
	done  bool
}

// submit starts root's fetch and, when more than k are in flight, verifies the
// oldest. snap is root's state after its root-level checks.
func (lp *leafPipeline) submit(root EnumeratedRoot, snap frontier) error {
	ch := make(chan *rootFetch, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- &rootFetch{err: panicError(fmt.Sprintf("the leaves fetch for root %q", root.RootID), r)}
			}
		}()
		ch <- fetchRootLeaves(lp.ctx, lp.cfg, lp.partition, root, lp.batchSize)
	}()
	lp.queue = append(lp.queue, pendingLeafRoot{root: root, fetch: ch, snap: snap})
	lp.inflight++
	for lp.inflight > lp.k {
		if err := lp.verifyOldest(); err != nil {
			return err
		}
	}
	return lp.settle()
}

// maxQueuedHeartbeats bounds how many heartbeat entries may wait behind a data
// root whose records are not yet verified. Heartbeats do not count toward
// RootConcurrency, so without a bound an idle partition (one data root, then
// heartbeats every few seconds) queues every heartbeat of the window: memory
// grows with the window, and the checkpoint cannot move past that data root
// until the pass ends. Verifying the oldest data root early costs only the
// prefetch overlap, and its fetch was started long before.
const maxQueuedHeartbeats = 64

// submitDone queues a root with nothing to fetch (a heartbeat). It counts as
// verified once every root before it is, so the checkpoint never moves past
// an unverified root. At most maxQueuedHeartbeats of them wait on an
// unverified data root: past that the oldest data root is verified now, which
// also releases the heartbeats behind it.
func (lp *leafPipeline) submitDone(snap frontier) error {
	lp.queue = append(lp.queue, pendingLeafRoot{snap: snap, done: true})
	if err := lp.settle(); err != nil {
		return err
	}
	// Every queue entry is either a fetch or a heartbeat, and settle left a
	// fetch at the head, so len(queue)-inflight is the heartbeats waiting.
	for len(lp.queue)-lp.inflight > maxQueuedHeartbeats && lp.inflight > 0 {
		if err := lp.verifyOldest(); err != nil {
			return err
		}
	}
	return nil
}

// settle advances the verified frontier over entries at the head of the queue
// that need no verification.
func (lp *leafPipeline) settle() error {
	for len(lp.queue) > 0 && lp.queue[0].done {
		p := lp.queue[0]
		lp.queue[0] = pendingLeafRoot{}
		lp.queue = lp.queue[1:]
		if err := lp.ps.reached(p.snap); err != nil {
			return err
		}
	}
	return nil
}

// drain verifies every root still in flight.
func (lp *leafPipeline) drain() error {
	for len(lp.queue) > 0 {
		if err := lp.verifyOldest(); err != nil {
			return err
		}
	}
	return nil
}

// verifyOldest verifies the root at the head of the queue (always one with a
// fetch: settle clears done entries) and any done entries behind it.
func (lp *leafPipeline) verifyOldest() error {
	p := lp.queue[0]
	lp.queue[0] = pendingLeafRoot{}
	lp.queue = lp.queue[1:]
	lp.inflight--
	prevLevel := lp.ps.level
	lp.ps.level = lvlLeaf
	err := verifyRootLeaves(lp.cfg, lp.partition, lp.ps, p.root, <-p.fetch)
	lp.ps.level = prevLevel
	if err != nil {
		return err
	}
	if err := lp.ps.reached(p.snap); err != nil {
		return err
	}
	return lp.settle()
}

// panicError turns a value recovered from a panic in what (a worker goroutine)
// into the error that ends the scan. Left unrecovered, the panic would exit the
// process with Go's own code 2, which the CLI reads as "findings".
func panicError(what string, r any) error {
	return fmt.Errorf("scan: internal error in %s (the verifier crashed; this is not a verification result): %v", what, r)
}

// recoverAsError is deferred by a worker goroutine to report its panic through
// *errp. It must be called directly by defer, or recover returns nil.
func recoverAsError(what string, errp *error) {
	if r := recover(); r != nil {
		*errp = panicError(what, r)
	}
}
