//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Config carries everything one Scan call needs: which partitions to walk,
// the notary_ts window, the anchor and notary-proxy clients, and the out-of-band
// trust roots.
type Config struct {
	// Partitions is the explicit set of partition indices to scan, as the
	// operator chose them. Step 6's partition_count coverage check is only ever
	// evaluated within this requested set. When it is empty, AllPartitions
	// asks Scan to resolve the set from the signed partition_count instead.
	Partitions []int
	// AllPartitions, when Partitions is empty, makes Scan resolve the set
	// itself as 0..N-1, where N is the partition_count attested by
	// signature-verified roots (see resolveAllPartitions). Ignored when
	// Partitions is non-empty: an explicit request always wins.
	AllPartitions bool
	FromTS        int64
	ToTS          int64
	Anchor        AnchorClient
	Notary        *NotaryClient
	// NotaryPubKey is the keyring of the notary's pinned ML-DSA-87 signing keys,
	// obtained out-of-band -- never trusted from a live endpoint alone. Roots and
	// heads are verified under it by key id (steps 2/5).
	NotaryPubKey *verify.Keyring
	// AnchorPubKey is the anchor tier's own out-of-band trust root (the
	// immudb server's signing key); unused for the S3 tier, whose binding is
	// a pure function of the object's own bytes.
	AnchorPubKey interface{}
	// TrustedNowMs is the verifier's trusted wall-clock (epoch-ms). It decides
	// the retention-floor evaluation (step 8), whether a head is future-dated or
	// stale, and, through the anchor clients, whether an S3 object lock has
	// lapsed. It must not be read from anything the audited system controls.
	TrustedNowMs int64
	// MaxHeadAge bounds how old a head's signed head_ts may be relative to
	// TrustedNowMs. The notary refreshes every head periodically, so a head
	// older than this is a stale-head finding (a rolled-back pointer bounded
	// to this much tail). Zero selects DefaultMaxHeadAge; a negative value
	// (NoHeadAgeLimit) disables the check, which the report then notes.
	MaxHeadAge time.Duration
	// Concurrency bounds how many partitions are scanned at once. Defaults to
	// min(len(Partitions), 2*GOMAXPROCS) when <= 0.
	Concurrency int
	// MaxMemoryBytes is the budget for notary response data held at once while
	// replies are in flight (DefaultMaxMemoryBytes when <= 0). The per-response
	// body caps are derived from it and from Concurrency and RootConcurrency
	// (see planMemory); a response over its cap fails the scan with an error
	// (never a finding) that names the knobs to change.
	MaxMemoryBytes int64
	// RootConcurrency bounds how many roots of one partition have their
	// /leaves and record-existence responses prefetched ahead of the
	// in-order verification. Defaults to DefaultRootConcurrency when <= 0;
	// 1 fetches each root just before it is verified.
	RootConcurrency int
	// MaxRoots, when positive, makes a partition fail with an error if the
	// window holds more than this many of its roots. 0 (the default) is
	// unlimited: the scan streams roots, so memory does not grow with the
	// window.
	MaxRoots int
	// RecordExistenceBatchSize bounds how many ids are sent per
	// record-existence request. Defaults to 500 when <= 0; values above
	// MaxRecordExistenceBatchSize (the proxy's per-request limit) are rejected.
	RecordExistenceBatchSize int
	// SkipContent disables per-record content verification (step 8's hash of
	// the stored record bytes). The default (false) gunzips and hashes every
	// found record's stored bytes and compares the digest with the
	// anchor-verified leaf hash; setting it makes a clean result attest
	// record EXISTENCE only (Result.ContentVerified is then false) and asks
	// the server not to send the bytes at all.
	SkipContent bool
	// MaxFindingsInMemory caps how many findings Result.Findings retains.
	// 0 selects DefaultMaxFindingsInMemory; a negative value retains none
	// (counts only). Findings past the cap still count toward
	// Result.FindingsTotal / FindingsByKind, set ExitCode, and reach
	// FindingSink.
	MaxFindingsInMemory int
	// FindingSink, when set, receives every finding as it is raised.
	FindingSink FindingSink
	// Progress, when set, is updated as the scan runs; poll its Snapshot to
	// render progress. Nil disables progress tracking.
	Progress *Progress
	// Checkpoint, when set, records each partition's last fully verified root
	// as the scan runs and, if it was opened with Resume, continues from the
	// roots it recorded. Nil disables checkpointing.
	Checkpoint *Checkpoint
	// FailFast stops the scan at the first finding instead of scanning the
	// whole window. The Result is then partial (StoppedEarly): ExitCode is 2
	// and its totals are a lower bound. The checkpoint stays resumable from
	// the last fully verified root.
	FailFast bool
	// TargetID identifies WHAT is being scanned (anchor endpoint/bucket/
	// database, notary URL, pinned key ids) in a form safe to store: no
	// credentials. A checkpoint records it and --resume refuses a checkpoint
	// written against a different target, so a staging checkpoint cannot mark
	// production partitions done. Empty is allowed (library callers).
	TargetID string

	col *findingCollector // set by Scan; shared across the all-partitions re-run
	// limits are the per-response body caps planned from MaxMemoryBytes by
	// scanPartitions; the zero value (a Config used directly) means the
	// default ceilings.
	limits memoryLimits
}

// partitionScan holds one partition's scan outcome, feeding both that
// partition's own findings and the cross-partition step-6 coverage check.
type partitionScan struct {
	partition         int
	rootsWalked       int // roots the partition's pass examined (the roots themselves are never retained)
	head              *AnchorPointer
	maxPartCount      int64
	col               *findingCollector
	nfindings         int // findings this partition has raised
	leavesCensused    int
	headOutsideWindow bool
	// tailFinding is set when the trailing-edge check produced a finding, so
	// the partition is never summarized as idle.
	tailFinding    bool
	nonLeafOffsets int64
	// enumerationFailed marks a partition whose root enumeration ended in a
	// chain finding (absent predecessor, chain inconsistency) before its roots
	// and head were read; step 6 must not then mistake it for a wiped partition.
	enumerationFailed bool
	// headMalformed marks a partition whose head pointer exists but is unusable.
	// It is reported once as an anchor-head finding; the missing-head and
	// whole-partition findings, which would describe the same pointer as absent,
	// are suppressed for it.
	headMalformed bool
	// hashAlg is the hash algorithm of the first signature-verified root this
	// partition walked (unspecified until then), for the cross-partition mixing
	// check.
	hashAlg notaryv1.HashAlgorithm
	notes   []string
	// recordsContentVerified counts found records whose stored bytes hashed to
	// the anchor-verified leaf hash.
	recordsContentVerified int

	ck       *Checkpoint
	progress *Progress
	// level says which part of the pass is raising findings (lvl*), and
	// tallies counts this partition's findings per level; see checkpoint.go.
	level   int
	tallies [numLevels]tally
	// front is the last fully verified root (nil before the first).
	front *frontier
	// resumedFrom is the boundary this run continued after; restored marks a
	// partition carried over whole from an earlier run.
	resumedFrom *Boundary
	restored    bool
}

// scanOnePartition runs the per-partition checks as a single streaming pass:
// roots are pulled one at a time from the anchor's enumeration; the anchor head
// is read and checked, the leading edge is checked, and each root goes through
// the per-root state machine (signature, listing, chain, anchor proof,
// offsets, then -- for a non-heartbeat root -- its leaf census and record
// existence and content) while only the previous root, the last root and
// counters are carried. Memory is O(1) roots however many the window holds.
// After the stream ends the window's trailing edge and the tail are checked
// against the last root.
func scanOnePartition(ctx context.Context, cfg Config, partition int) (ps partitionScan, err error) {
	ps = partitionScan{partition: partition, col: cfg.col, ck: cfg.Checkpoint, progress: cfg.Progress, level: lvlBase}

	var resume *Boundary
	if pc, ok := cfg.Checkpoint.prior(partition); ok {
		ps.restore(pc)
		if pc.Done {
			// Finished in an earlier run, including its head and tail checks.
			cfg.Progress.partitionDone(partition)
			return ps, nil
		}
		resume = ps.resumedFrom
	}
	// Whatever the exit, keep the verified progress: an interrupted or failed
	// scan resumes from it.
	defer func() {
		if cerr := ps.flushCheckpoint(err == nil); err == nil {
			err = cerr
		}
	}()
	cfg.Progress.setPhase(partition, PhaseEnumerate)

	// A root hidden by a delete marker never shows up in the enumeration below.
	// This check covers the whole window and runs whenever the partition is
	// scanned (a partition carried over whole from a checkpoint is not
	// re-scanned), so its findings are raised at lvlHead and are not
	// carried in a checkpoint (see lvlHead).
	ps.level = lvlHead
	if dc, ok := cfg.Anchor.(DeleteMarkerChecker); ok {
		keys, note, derr := dc.DeleteMarkersInWindow(ctx, partition, cfg.FromTS, cfg.ToTS)
		if derr != nil {
			return ps, fmt.Errorf("scan: partition %d: %w", partition, derr)
		}
		if note != "" {
			ps.addNote(fmt.Sprintf("partition %d: %s", partition, note))
		}
		if len(keys) > 0 {
			count := fmt.Sprint(len(keys))
			if len(keys) >= maxDeleteMarkerKeys {
				count = "at least " + count // the listing is capped
			}
			ps.add(Finding{
				Kind: KindAnchorDeleteMarker, Partition: partition,
				Detail: fmt.Sprintf("%s delete marker(s) on root objects in the window (first: %q): a root was deleted from the versioned bucket and is hidden from enumeration", count, keys[0]),
			})
		}
	}

	ps.level = lvlBase

	// A resumed partition enumerates from its boundary root's notary_ts_to (the
	// boundary root itself is re-read to check it against the stored hash).
	fromTS := cfg.FromTS
	if resume != nil {
		fromTS = resume.NotaryTsTo
	}
	// The anchor client enumerates with the scan's own limits and its own decision
	// on which heads are authentic (see headAuthFunc), not copies of them.
	enumCtx := withHeadAuth(withChainWalkCap(ctx, cfg.limits.chainWalkSteps),
		func(h *AnchorPointer) string { return headAuthDetail(cfg, h) })
	it, err := cfg.Anchor.EnumerateRootsInWindow(enumCtx, partition, fromTS, cfg.ToTS)
	if err != nil {
		if recordEnumerationFinding(&ps, partition, err) {
			cfg.Progress.partitionDone(partition)
			return ps, ps.flushDone()
		}
		return ps, fmt.Errorf("scan: partition %d: enumerate-roots-in-window failed: %w", partition, err)
	}
	if cfg.MaxRoots > 0 {
		it = &cappedRoots{RootIterator: it, partition: partition, max: cfg.MaxRoots}
	}
	stream := newRootOrderer(it, partition, &ps)
	if resume != nil {
		stream.lastTS, stream.hasLast = resume.NotaryTsTo, true
	}
	defer func() { _ = stream.Close() }()

	// The first root is read before the head so a chain finding that ends
	// enumeration at the window's leading edge (an absent predecessor) skips the
	// partition's remaining checks, as an enumeration failure always has.
	// On a resumed run that first root is a re-read already-verified root (or
	// one before the boundary), so an ordering finding about it belongs to this
	// run (lvlRoot), exactly as in the skip loop below: raised at the base
	// level it would be saved into the checkpoint and re-counted on every
	// resume.
	if resume != nil {
		ps.level = lvlRoot
	}
	root, ok, err := stream.next(ctx)
	if err != nil {
		if recordEnumerationFinding(&ps, partition, err) {
			cfg.Progress.partitionDone(partition)
			return ps, ps.flushDone()
		}
		return ps, fmt.Errorf("scan: partition %d: enumerate-roots-in-window failed: %w", partition, err)
	}
	cfg.Progress.setPhase(partition, PhaseRoots)

	ps.level = lvlHead
	head, err := cfg.Anchor.AnchorHead(ctx, partition)
	var malformedHead *MalformedHeadError
	switch {
	case errors.As(err, &malformedHead):
		// The pointer lives in a mutable object, so an unusable one is tamper
		// evidence like any other forged pointer: a finding for this partition,
		// not an aborted scan. Its other checks and the other partitions go on.
		ps.add(Finding{
			Kind: KindAnchorHead, Partition: partition,
			Detail: fmt.Sprintf("the anchor head pointer is unusable (%s) -- an edited or corrupt pointer; the tail check cannot rely on it", malformedHead.Detail),
		})
		ps.headMalformed = true
		head = nil
	case err != nil:
		return ps, fmt.Errorf("scan: partition %d: anchor-head failed: %w", partition, err)
	}
	if head != nil {
		// An unsigned, forged or implausibly-timed head is treated exactly like
		// a malformed one: reported once, unusable for the tail check.
		if d := headAuthDetail(cfg, head); d != "" {
			ps.add(Finding{
				Kind: KindAnchorHead, Partition: partition, RootID: head.RootID,
				Detail: fmt.Sprintf("the anchor head is not authentic (%s) -- an edited, forged or replayed pointer; the tail check cannot rely on it", d),
			})
			ps.headMalformed = true
			head = nil
		}
	}
	ps.head = head

	if head != nil {
		f, err := checkHeadAgainstSignedRoot(ctx, cfg, partition, head)
		if err != nil {
			return ps, err
		}
		ps.add(f...)
		if stale := checkHeadFreshness(cfg, partition, head); stale != nil {
			ps.add(*stale)
		}
	}

	// A resumed partition's leading edge was checked by the run that began it.
	ps.level = lvlBase
	if ok && resume == nil {
		f, note, err := checkLeadingEdge(ctx, cfg, partition, root)
		if err != nil {
			return ps, err
		}
		ps.add(f...)
		if note != "" {
			ps.addNote(note)
		}
	}

	// The leaf pipeline prefetches over a context cancelled on return, so an
	// early exit does not leave fetches running.
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	leaves := newLeafPipeline(pctx, cfg, partition, &ps)

	// pull advances to the next root. It reports done=true when a chain finding
	// ended enumeration mid-window: the roots already seen keep their verdicts
	// and the partition's tail checks are skipped.
	pull := func() (done bool, err error) {
		ps.level = lvlRoot
		root, ok, err = stream.next(ctx)
		if err == nil {
			return false, nil
		}
		if !recordEnumerationFinding(&ps, partition, err) {
			return false, fmt.Errorf("scan: partition %d: enumerate-roots-in-window failed: %w", partition, err)
		}
		if err := leaves.drain(); err != nil {
			return false, err
		}
		cfg.Progress.partitionDone(partition)
		return true, ps.flushDone()
	}

	var prev *EnumeratedRoot // the last root processed: the chain link the next must match
	if resume != nil {
		// Roots sharing the boundary's notary_ts_to that sort before it were
		// verified already; skip to the boundary itself.
		for ok && root.RootID != resume.RootID {
			if root.Root.GetNotaryTsTo() > resume.NotaryTsTo {
				break
			}
			if done, err := pull(); done || err != nil {
				return ps, err
			}
		}
		if ok && root.RootID == resume.RootID {
			// A finding about the boundary root belongs to this run, not to
			// the base tally the checkpoint carries: otherwise it is saved
			// and re-raised on every later resume.
			ps.level = lvlRoot
			ps.add(checkResumeBoundary(partition, root, *resume)...)
			rootCopy := root
			prev = &rootCopy
			if done, err := pull(); done || err != nil {
				return ps, err
			}
		} else {
			ps.level = lvlRoot
			ps.add(Finding{
				Kind: KindChain, Partition: partition, RootID: resume.RootID,
				Detail: fmt.Sprintf("checkpoint boundary root %q (notary_ts_to=%d), fully verified by an earlier run, is no longer listed in the anchor -- root(s) deleted since", resume.RootID, resume.NotaryTsTo),
			})
		}
	}

	for ok {
		ps.level = lvlRoot
		if err := checkRoot(ctx, cfg, partition, &ps, root, prev); err != nil {
			return ps, err
		}
		ps.rootsWalked++
		cfg.Progress.rootDiscovered(partition)
		snap := ps.snapshotRoot(root)
		// Steps 7-8: a heartbeat root has no leaves, so only the others
		// are queued for batch density and record existence.
		if isHeartbeat(root.Root) {
			cfg.Progress.heartbeatRootDone(partition)
			err = leaves.submitDone(snap)
		} else {
			err = leaves.submit(root, snap)
		}
		if err != nil {
			return ps, err
		}
		rootCopy := root
		prev = &rootCopy

		if done, err := pull(); done || err != nil {
			return ps, err
		}
	}
	cfg.Progress.rootPassFinished(partition)

	// Step 5a: trailing edge of a historical window (head after the window).
	ps.level = lvlEnd
	tf, err := checkTrailingEdge(ctx, cfg, partition, prev, head, ps.addNote)
	if err != nil {
		return ps, err
	}
	if ps.headMalformed {
		tf = dropFindingKind(tf, KindMissingHead) // already reported as a malformed pointer
	}
	if len(tf) > 0 {
		ps.tailFinding = true
		ps.add(tf...)
	}

	checkTail(cfg, partition, &ps, prev, head)

	// A partition with in-window roots but no head: the pointer was deleted.
	if head == nil && prev != nil && !ps.headMalformed && !hasFindingKind(tf, KindMissingHead) {
		ps.tailFinding = true
		ps.add(Finding{
			Kind: KindMissingHead, Partition: partition, RootID: prev.RootID,
			Detail: fmt.Sprintf("partition %d has %d root(s) in-window but no anchor head at all -- the head pointer (and the partition_count it attests) was deleted", partition, ps.rootsWalked),
		})
	}

	cfg.Progress.setPhase(partition, PhaseRecords)
	if err := leaves.drain(); err != nil {
		return ps, err
	}

	cfg.Progress.partitionDone(partition)
	return ps, ps.flushDone()
}

// flushDone records the partition as finished.
func (ps *partitionScan) flushDone() error { return ps.flushCheckpoint(true) }

// checkResumeBoundary re-checks the boundary root of a resumed partition
// against what the earlier run recorded. The anchor is re-read, so a root that
// was altered or replaced since is a finding; the next root's chain link is
// then checked against this root's hash, which equals the stored one.
func checkResumeBoundary(partition int, root EnumeratedRoot, b Boundary) []Finding {
	hash := auditcore.B64URLEncode(root.Root.GetRootHash())
	toSeq := root.Root.GetToSeq()
	ts := root.Root.GetNotaryTsTo()
	if hash == b.RootHashB64 && toSeq == b.ToSeq && ts == b.NotaryTsTo {
		return nil
	}
	return []Finding{{
		Kind: KindChain, Partition: partition, RootID: root.RootID,
		Detail: fmt.Sprintf("checkpoint boundary root %q no longer matches what the earlier run verified (root_hash %q vs %q, to_seq %d vs %d, notary_ts_to %d vs %d): the root changed since", root.RootID, hash, b.RootHashB64, toSeq, b.ToSeq, ts, b.NotaryTsTo),
	}}
}

// hasFindingKind reports whether fs contains a finding of the given kind.
func hasFindingKind(fs []Finding, kind FindingKind) bool {
	for _, f := range fs {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

// dropFindingKind returns fs without the findings of the given kind.
func dropFindingKind(fs []Finding, kind FindingKind) []Finding {
	out := fs[:0:0]
	for _, f := range fs {
		if f.Kind != kind {
			out = append(out, f)
		}
	}
	return out
}

// recordEnumerationFinding converts a typed enumeration failure into a chain
// finding on ps and reports true; any other error is an infrastructure failure
// and reports false.
func recordEnumerationFinding(ps *partitionScan, partition int, err error) bool {
	var absent *AbsentPredecessorError
	if errors.As(err, &absent) {
		// A signed root names a predecessor that the verified store does not
		// hold: a deleted root. That is tamper evidence (a finding), not an
		// infrastructure failure. The chain cannot be enumerated further, so
		// the partition's remaining checks are skipped.
		ps.add(Finding{
			Kind: KindChain, Partition: partition, RootID: absent.NamedBy,
			Detail: fmt.Sprintf("predecessor %q named by this root's prev_root_id does not exist in the anchor's verified store -- root(s) deleted", absent.PredecessorID),
		})
		ps.enumerationFailed = true
		return true
	}
	var missing *IndexedRootMissingError
	if errors.As(err, &missing) {
		// The index lists a root the verified store does not hold: a deleted
		// root, reported like an absent predecessor.
		ps.add(Finding{
			Kind: KindChain, Partition: partition, RootID: missing.RootID,
			Detail: fmt.Sprintf("root %q is listed by the discovery index but does not exist in the anchor's verified store -- root deleted", missing.RootID),
		})
		ps.enumerationFailed = true
		return true
	}
	if errors.Is(err, ErrMalformedRootKey) {
		// An object under the partition's roots/ prefix is not named like a
		// root: planted, renamed or corrupt. The listing is unsigned, so it is
		// reported, not believed and not fatal; enumeration of this partition
		// cannot go on past it.
		ps.add(malformedKeyFinding(partition, err))
		ps.enumerationFailed = true
		return true
	}
	var inconsistent *ChainInconsistencyError
	if errors.As(err, &inconsistent) {
		// The discovery index lists a root that the signed chain does not
		// contain (e.g. one listed under the wrong partition). The index is
		// untrusted and the chain is signed, so this is a finding; the
		// partition's chain cannot be enumerated, so its other checks are
		// skipped, as for an absent predecessor.
		ps.add(Finding{
			Kind: KindChain, Partition: partition, RootID: inconsistent.RootID,
			Detail: inconsistent.Detail,
		})
		ps.enumerationFailed = true
		return true
	}
	return false
}

// DeleteMarkerChecker is optionally implemented by an AnchorClient backed by a
// versioned object store. It reports root objects hidden by delete markers in
// [fromTS, toTS); a non-empty note means the check could not be made.
type DeleteMarkerChecker interface {
	DeleteMarkersInWindow(ctx context.Context, partition int, fromTS, toTS int64) (keys []string, note string, err error)
}

// maxNotesPerPartition bounds the informational notes kept per partition. A
// note is raised per root whose WORM lock has lapsed, which on a historical
// window is every root; unbounded they would grow with the window, be copied
// into every checkpoint write and could push the file past the size --resume
// accepts.
const maxNotesPerPartition = 50

// addNote records an informational note once, keeping at most
// maxNotesPerPartition plus one "suppressed" marker.
func (ps *partitionScan) addNote(n string) {
	// A note from a check that re-runs on resume may already be carried over.
	for _, have := range ps.notes {
		if have == n {
			return
		}
	}
	switch {
	case len(ps.notes) < maxNotesPerPartition:
		ps.notes = append(ps.notes, n)
	case len(ps.notes) == maxNotesPerPartition:
		ps.notes = append(ps.notes, fmt.Sprintf("partition %d: further notes suppressed (limit %d per partition)", ps.partition, maxNotesPerPartition))
	}
}

func newLeafPipeline(ctx context.Context, cfg Config, partition int, ps *partitionScan) *leafPipeline {
	batchSize := cfg.RecordExistenceBatchSize
	if batchSize <= 0 {
		batchSize = 500
	}
	k := cfg.RootConcurrency
	if k <= 0 {
		k = DefaultRootConcurrency
	}
	return &leafPipeline{ctx: ctx, cfg: cfg, partition: partition, ps: ps, batchSize: batchSize, k: k}
}

// dedupePartitions drops repeated partition indices, keeping first-seen order,
// so a partition listed twice is not scanned twice with duplicated findings.
func dedupePartitions(in []int) []int {
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Scan runs the completeness scan across cfg.Partitions for the notary_ts
// window [cfg.FromTS, cfg.ToTS).
//
// A non-nil error does not always mean "no verdict". When the scan fails or is
// interrupted after at least one finding was raised -- including a failure to
// write a finding to Config.FindingSink -- Scan returns a populated Result
// together with the error: Result.Aborted is true, Result.ExitCode is 2 and
// FindingsTotal, FindingsByKind and Findings hold what was raised (lower
// bounds). A caller must check Result.Aborted (or ExitCode == 2) before it
// discards the Result on error, and report exit 2 with the error as a
// diagnostic. With no findings raised the Result is empty and the error alone
// is reported (exit 3).
func Scan(ctx context.Context, cfg Config) (res Result, err error) {
	if len(cfg.Partitions) == 0 && !cfg.AllPartitions {
		return Result{}, fmt.Errorf("scan: no partitions requested")
	}
	if cfg.Notary == nil {
		return Result{}, fmt.Errorf("scan: Config.Notary must not be nil")
	}
	if cfg.Anchor == nil {
		return Result{}, fmt.Errorf("scan: Config.Anchor must not be nil")
	}
	if cfg.NotaryPubKey == nil {
		return Result{}, fmt.Errorf("scan: Config.NotaryPubKey must not be nil: every root and head is verified under a pinned key")
	}
	if cfg.RecordExistenceBatchSize > MaxRecordExistenceBatchSize {
		return Result{}, fmt.Errorf("scan: RecordExistenceBatchSize %d exceeds the notary proxy's limit of %d ids per request", cfg.RecordExistenceBatchSize, MaxRecordExistenceBatchSize)
	}
	cfg.col = newFindingCollector(cfg.FindingSink, cfg.MaxFindingsInMemory)
	cfg.col.progress = cfg.Progress
	// A sink error (always) or the first finding (FailFast) cancels the scan.
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cfg.col.cancel = cancel
	cfg.col.failFast = cfg.FailFast
	cfg.col.onSinkErr = cfg.Checkpoint.freeze
	if cfg.Checkpoint != nil {
		if d, ok := cfg.FindingSink.(DurableFindingSink); ok {
			cfg.Checkpoint.mu.Lock()
			cfg.Checkpoint.syncFindings = d.Sync
			cfg.Checkpoint.mu.Unlock()
		}
		fp := checkpointFingerprint{
			FromTS: cfg.FromTS, ToTS: cfg.ToTS, AnchorTier: cfg.Anchor.Tier(), Target: cfg.TargetID,
			SkipContent: cfg.SkipContent, AllPartitions: len(cfg.Partitions) == 0,
			// The effective verdict thresholds (see checkpointFingerprint).
			MaxHeadAgeMs: cfg.maxHeadAge().Milliseconds(),
		}
		// The anchor delay is applied by the anchor client, not by the scan, so ask
		// the client for its own effective bound instead of duplicating the setting.
		// An anchor with no such bound (S3, or a test double) records 0.
		if b, ok := cfg.Anchor.(anchorDelayBounded); ok {
			fp.MaxAnchorDelayMs = b.AnchorDelayBound().Milliseconds()
		}
		if !fp.AllPartitions {
			fp.Partitions = append([]int(nil), dedupePartitions(cfg.Partitions)...)
			sort.Ints(fp.Partitions)
		}
		if err := cfg.Checkpoint.begin(fp); err != nil {
			return Result{}, err
		}
		defer func() {
			if ferr := cfg.Checkpoint.finish(err == nil && !res.StoppedEarly); ferr != nil && err == nil {
				err = ferr
			}
			if err == nil {
				res.Segments = cfg.Checkpoint.segments() // now with this run's final outcome
			}
		}()
	}
	if len(cfg.Partitions) == 0 {
		res, err = scanAllPartitions(sctx, cfg)
	} else {
		res, err = scanPartitions(sctx, cfg)
	}
	// The scan was cancelled by the collector, not (necessarily) by the caller.
	if serr := cfg.col.sinkErr(); serr != nil {
		serr = fmt.Errorf("scan: writing findings: %w", serr)
		if cfg.col.count() == 0 {
			return Result{}, serr
		}
		// Findings were raised before (or by) the failed write: they must
		// still exit 2, so return them with the error rather than an empty Result.
		if res.FindingsTotal == 0 {
			res = cfg.col.partialResult(cfg)
		}
		res.StoppedEarly = false
		res.Aborted = true
		res.ExitCode = 2
		if cfg.Checkpoint != nil {
			res.CheckpointPath = cfg.Checkpoint.Path()
			res.Resumed = cfg.Checkpoint.Resumed()
		}
		return res, serr
	}
	if err != nil && ctx.Err() == nil && cfg.col.failedFast() {
		// FailFast stopped the scan at its first finding; whatever the
		// interrupted workers returned is cancellation noise.
		res = cfg.col.partialResult(cfg)
		if cfg.Checkpoint != nil {
			res.CheckpointPath = cfg.Checkpoint.Path()
			res.Resumed = cfg.Checkpoint.Resumed()
		}
		return res, nil
	}
	if err != nil && cfg.col.count() > 0 {
		// The scan failed (or was interrupted) after raising findings. Do not
		// let the error erase them: return what the collector knows, flagged
		// Aborted, alongside the error. Every count is a lower bound.
		res = cfg.col.partialResult(cfg)
		res.StoppedEarly = false
		res.Aborted = true
		if cfg.Checkpoint != nil {
			res.CheckpointPath = cfg.Checkpoint.Path()
			res.Resumed = cfg.Checkpoint.Resumed()
		}
		return res, err
	}
	return res, err
}
