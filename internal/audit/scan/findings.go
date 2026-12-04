//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"sort"
	"sync"
)

// DefaultMaxFindingsInMemory is how many findings Result.Findings retains
// when Config.MaxFindingsInMemory is unset. Beyond it findings are counted
// (Result.FindingsTotal, Result.FindingsByKind) and, when a Config.FindingSink
// is set, streamed -- but not kept.
const DefaultMaxFindingsInMemory = 1000

// FindingSink receives every finding as the scan raises it, so a scan with
// millions of findings is recorded in full without holding them in memory.
// WriteFinding is called serially (never concurrently), in arrival order,
// which interleaves partitions. A WriteFinding error aborts the scan.
type FindingSink interface {
	WriteFinding(f Finding) error
	// Reset discards everything written so far. The all-partitions scan calls
	// it when it must re-run over a wider partition set, so the stream never
	// carries a finding twice.
	Reset() error
}

// DurableFindingSink is a FindingSink that can force what it has written to
// stable storage. With a checkpoint, the scan calls Sync before each checkpoint
// write, so a checkpoint never records progress past a finding that a crash or
// power loss could take back. Sync may run concurrently with WriteFinding.
type DurableFindingSink interface {
	FindingSink
	Sync() error
}

// FindingKind names the kind of discrepancy a Finding reports. The kinds, the
// scan step that raises each and the conditions are specified in the Audit
// Integrity Specification (docs/docs/reference/audit-integrity-spec.md, section
// "Finding kinds"); this list is the code's single authoritative copy.
//
// Every finding is equally serious: any one means the scanned window is NOT
// verified clean (exit code 2). There is no severity ordering. A resource limit
// or unusable infrastructure is an error (exit code 3), never a finding.
type FindingKind string

const (
	// KindRootSignature (step 2): a root has no signature, an invalid
	// signature, a key_id that matches no pinned notary key, or a payload that
	// fails the envelope rules (unsupported format_version or hash_alg, a signed
	// key_id that differs from the envelope's).
	KindRootSignature FindingKind = "root-signature"

	// KindChain (steps 1, 2): a root's prev_root_hash does not match its
	// predecessor, a predecessor is missing or was deleted, the enumerated
	// roots are not ascending by notary_ts_to, a root's notary_ts_to does not
	// strictly exceed its predecessor's, two roots name the same predecessor (a
	// fork), or the chain (or the partitions) mix hash algorithms.
	KindChain FindingKind = "chain"

	// KindListingMismatch (steps 1, 2, 5): an anchor listing or discovery-index
	// entry disagrees with the signed root it points at (wrong partition, or a
	// key timestamp that differs from the root's notary_ts_to), or the walk
	// back from the first root after the window exceeded its step limit.
	KindListingMismatch FindingKind = "listing-mismatch"

	// KindAnchorProof (step 3): a root's anchor proof failed: the immudb proofs,
	// or, on S3, the object's checksum, content, version or Object Lock.
	KindAnchorProof FindingKind = "anchor-proof"

	// KindContiguity (step 4): a root starts at or before the last offset of its
	// predecessor (overlap or regression). A forward jump is NOT a finding.
	KindContiguity FindingKind = "contiguity"

	// KindAnchorHead (step 5): the head pointer is unusable (not a signed
	// envelope carrying a head), fails the envelope rules (unsigned, signed by an
	// unpinned key, invalid signature, unsupported hash_alg or format_version),
	// carries an implausible head_ts, or disagrees with the signed root it names.
	KindAnchorHead FindingKind = "anchor-head"

	// KindStaleHead (step 5): the head is authentic but its signed head_ts is
	// older than --max-head-age. The notary refreshes the head even for an
	// idle partition, so an old head means a replayed (rolled-back) pointer,
	// a stalled producer, or a decommissioned deployment. The head is still
	// used for the tail check.
	KindStaleHead FindingKind = "stale-head"

	// KindTailTruncation (step 5): roots at the end of the window were
	// withheld. Raised against the head pointer, or by the trailing-edge walk.
	KindTailTruncation FindingKind = "tail-truncation"

	// KindMissingHead (step 5): a partition that has roots has no head pointer.
	// Deleting the pointer also deletes the partition_count it attests.
	KindMissingHead FindingKind = "missing-head"

	// KindPartitionCoverage (step 6): a partition expected from the signed
	// partition_count has no roots in the window, or the window was emptied.
	KindPartitionCoverage FindingKind = "partition-coverage"

	// KindAnchorDeleteMarker (step 3, S3 only): a delete marker hides a root
	// object from the listing the scan walks.
	KindAnchorDeleteMarker FindingKind = "anchor-delete-marker"

	// KindBatchDensity (step 7): the leaves served for a root do not recompute
	// to its anchored Merkle root. Pinpointable (to the root, with no offset).
	KindBatchDensity FindingKind = "batch-density"

	// KindRecordExistence (step 8): a sealed record is absent but still inside
	// its retention floor, its authorization could not be determined, or leaves
	// sharing an id carry different hashes (the same id and the same hash at two
	// positions is a benign retry, reported as a note only). Pinpointable.
	KindRecordExistence FindingKind = "record-existence"

	// KindRecordContent (step 8): a record's stored bytes do not hash to its
	// anchored leaf hash (or are missing, undecodable or oversized). Pinpointable.
	KindRecordContent FindingKind = "record-content"

	// KindExistenceResponse (step 8): the notary proxy's record-existence reply
	// carried an unrequested or duplicate row, a found row whose leaf hash
	// differs from the anchor-verified one, or an oversized row when content was
	// not requested. It shows the proxy misbehaving, not a sealed record
	// missing, so it is never pinpointed.
	KindExistenceResponse FindingKind = "existence-response"
)

// Pinpointable reports whether a finding of this kind names a (partition, root,
// record) that a counter-example bundle can be built around: a sealed record or
// batch that is absent, altered or untrustworthy. KindExistenceResponse is
// deliberately not one: it describes the proxy's reply, and a bundle built from
// it would assert an absence that is not real.
func (k FindingKind) Pinpointable() bool {
	return k == KindBatchDensity || k == KindRecordExistence || k == KindRecordContent
}

// findingCollector is the scan's single findings accumulator: it streams to
// the sink, keeps a capped in-memory sample, and tallies the rest.
type findingCollector struct {
	mu       sync.Mutex
	sink     FindingSink
	max      int // <= 0: retain none (counts only)
	total    int
	kept     []Finding
	byKind   map[string]int
	firstPin *Finding
	covered  map[int]bool // partitions with a partition-coverage finding
	err      error
	progress *Progress // optional live-progress tracker

	// cancel stops the scan. The collector calls it on the first sink error
	// (always) and on the first finding when failFast is set.
	cancel    context.CancelFunc
	failFast  bool
	onSinkErr func() // called once, with the lock held, on the first sink error
	stopped   bool   // failFast fired: the scan was cut short by its first finding
}

func newFindingCollector(sink FindingSink, max int) *findingCollector {
	if max == 0 {
		max = DefaultMaxFindingsInMemory
	}
	return &findingCollector{sink: sink, max: max, byKind: map[string]int{}, covered: map[int]bool{}}
}

func (c *findingCollector) add(f Finding) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total++
	c.byKind[string(f.Kind)]++
	if f.Kind == KindPartitionCoverage {
		c.covered[f.Partition] = true
	}
	if c.firstPin == nil && f.Kind.Pinpointable() {
		cp := f
		c.firstPin = &cp
	}
	if len(c.kept) < c.max {
		c.kept = append(c.kept, f)
	}
	if c.sink != nil && c.err == nil {
		if c.err = c.sink.WriteFinding(f); c.err != nil {
			// A finding that was not saved must not be skipped over: freeze the
			// checkpoint and stop the scan rather than run on for hours.
			if c.onSinkErr != nil {
				c.onSinkErr()
			}
			if c.cancel != nil {
				c.cancel()
			}
		}
	}
	if c.failFast && !c.stopped {
		c.stopped = true
		if c.cancel != nil {
			c.cancel()
		}
	}
	c.progress.finding(f)
}

// sinkErr returns the first findings-sink error, if any.
func (c *findingCollector) sinkErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// count returns how many findings have been raised so far.
func (c *findingCollector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

// partialResult is the Result of a scan that FailFast cut short: only what the
// collector knows. Every count is a lower bound.
func (c *findingCollector) partialResult(cfg Config) Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	byKind := make(map[string]int, len(c.byKind))
	for k, v := range c.byKind {
		byKind[k] = v
	}
	return Result{
		ExitCode:          2,
		StoppedEarly:      true,
		AllPartitions:     len(cfg.Partitions) == 0,
		ContentVerified:   !cfg.SkipContent,
		VerdictTier:       cfg.Anchor.Tier(),
		Findings:          c.keptSorted(),
		FindingsTotal:     c.total,
		FindingsByKind:    byKind,
		FindingsTruncated: c.total > len(c.kept),
		Pinpointed:        c.firstPin,
	}
}

// failedFast reports whether failFast cut the scan short.
func (c *findingCollector) failedFast() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped
}

// addPrior counts findings an earlier run raised (their details are in that
// run's findings stream), so a resumed scan's totals and exit code cover the
// whole window.
func (c *findingCollector) addPrior(t tally) {
	if t.total == 0 {
		return
	}
	c.mu.Lock()
	c.total += t.total
	for k, v := range t.byKind {
		c.byKind[k] += v
	}
	c.mu.Unlock()
}

// reset forgets every finding (and resets the sink) ahead of a re-run.
func (c *findingCollector) reset() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total, c.kept, c.firstPin = 0, nil, nil
	c.byKind = map[string]int{}
	c.covered = map[int]bool{}
	c.err = nil
	if c.sink != nil {
		return c.sink.Reset()
	}
	return nil
}

// keptSorted returns the retained sample grouped by partition (stable, so one
// partition's findings keep their scan order despite concurrent partitions).
// It takes no lock: call it with the collector's lock held, or after every
// partition worker has finished (as scanPartitions does).
func (c *findingCollector) keptSorted() []Finding {
	out := append([]Finding(nil), c.kept...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Partition < out[j].Partition })
	return out
}

// add records one finding raised by this partition's scan.
func (ps *partitionScan) add(fs ...Finding) {
	if ps == nil {
		return // an ordering-only caller (OrderRootsByChain) discards findings
	}
	for _, f := range fs {
		ps.nfindings++
		ps.tallies[ps.level].inc(string(f.Kind))
		ps.col.add(f)
	}
}
