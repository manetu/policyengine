//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

// This file implements step 6 and the partition fan-out: choosing the
// partition set (all partitions from the signed partition_count, or an
// explicit list), scanning partitions concurrently and merging results.
// See doc.go for the map of steps to files.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"

	"golang.org/x/sync/errgroup"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// maxAutoPartitions bounds how many partitions the all-partitions mode will
// scan on the strength of an attested partition_count. A real count is
// small; the bound only keeps a corrupt or hostile value from fanning out.
const maxAutoPartitions = 4096

// scanAllPartitions resolves the partition set from the anchor and scans it.
// Partitions are always contiguous 0..N-1, so the only question is N, and N is
// attested by the notary's signature on every root. N is first read from
// partition 0's head root (one fetch and one signature check, not a scan); the
// scan then runs over 0..N-1, and if the roots it walked attest a LARGER count
// (a partition was added since the head root was sealed) it runs once more
// over the wider set. The set only ever grows and is capped, so this ends.
//
// Spec: audit-integrity-spec, "Completeness scan", step 6 (partition coverage; all-partitions mode).
func scanAllPartitions(ctx context.Context, cfg Config) (Result, error) {
	n, err := probePartitionCount(ctx, cfg)
	if err != nil {
		return Result{}, err
	}
	if n < 1 {
		n = 1 // nothing attested yet: scan partition 0 so the usual notes and findings appear
	}
	for {
		cfg.Partitions = make([]int, n)
		for i := range cfg.Partitions {
			cfg.Partitions[i] = i
		}
		if err := cfg.col.reset(); err != nil {
			return Result{}, fmt.Errorf("scan: resetting findings sink: %w", err)
		}
		cfg.Progress.reset(cfg.Partitions)
		cfg.Checkpoint.reset()
		res, err := scanPartitions(ctx, cfg)
		if err != nil {
			return res, err
		}
		res.AllPartitions = true
		next, err := nextPartitionCount(res.AttestedPartitionCount, n, cfg.col.failedFast() || cfg.col.count() > 0, ctx.Err())
		if err != nil {
			return res, err
		}
		if next == 0 {
			return res, nil
		}
		n = next
	}
}

// nextPartitionCount decides what follows an all-partitions pass over n
// partitions whose roots attest the given count. It returns 0 when the pass is
// final and the partition count to scan next when it must widen.
//
// A widened run starts by resetting the findings sink, so it must not follow a
// pass that already raised findings (whether or not --fail-fast cut it short):
// that would discard them, and a later infrastructure failure would then turn
// the verdict from exit 2 into exit 3. The pass is final instead; its result
// already lists the attested partitions it did not scan. An interrupt is
// different: the attested partitions have not been scanned, so the scan is
// incomplete and must say so with an error rather than return a result (and a
// checkpoint) that reads as finished.
func nextPartitionCount(attested int64, n int, haveFindings bool, ctxErr error) (int, error) {
	if attested <= int64(n) || haveFindings {
		return 0, nil
	}
	if ctxErr != nil {
		return 0, ctxErr
	}
	if attested > maxAutoPartitions {
		return 0, fmt.Errorf("scan: attested partition_count %d exceeds the automatic limit of %d; pass --partitions explicitly", attested, maxAutoPartitions)
	}
	return int(attested), nil
}

// probePartitionCount returns the partition_count attested by partition 0's
// head root, or 0 when that root is unusable. A scan that includes partition 0
// reports the underlying problem as a finding; the caller must treat 0 as an
// error when partition 0 is not being scanned. It is an error when the count cannot be
// determined and nothing later would say so: partition 0 has no head, the head
// is malformed, or the head root is validly signed but attests no count >= 1.
// Only a root whose signature verifies under the pinned keys can supply the
// count.
//
// Spec: audit-integrity-spec, "Completeness scan", step 6 (partition count from partition 0).
func probePartitionCount(ctx context.Context, cfg Config) (int, error) {
	head, err := cfg.Anchor.AnchorHead(ctx, 0)
	var malformedHead *MalformedHeadError
	if errors.As(err, &malformedHead) {
		// The signed partition_count is reached through this pointer, so an
		// unusable one leaves the partition set unknown. Guessing would silently
		// skip partitions; ask for an explicit list instead.
		return 0, fmt.Errorf("scan: partition 0's anchor head is unusable (%s), so the partition count cannot be determined; pass --partitions explicitly", malformedHead.Detail)
	}
	if err != nil {
		return 0, fmt.Errorf("scan: reading partition 0's anchor head: %w", err)
	}
	if head == nil {
		// Fail closed: deleting partition 0's head also removes the attested
		// partition_count, and guessing n=1 would silently skip every other
		// partition.
		return 0, fmt.Errorf("scan: partition 0 has no anchor head, so the partition count cannot be determined (never anchored, or the head was deleted); pass --partitions explicitly")
	}
	// The count is attested through this head, so it must verify: an unsigned
	// or forged head could otherwise steer the partition set. Fail closed, as
	// for a missing head.
	if d := headAuthDetail(cfg, head); d != "" {
		return 0, fmt.Errorf("scan: partition 0's anchor head is not authentic (%s), so the partition count cannot be determined; pass --partitions explicitly", d)
	}
	root, err := cfg.Anchor.FetchRoot(ctx, 0, head.RootID)
	if errors.Is(err, ErrAmbiguousRoot) || errors.Is(err, ErrMalformedRootKey) {
		return 0, nil // the scan of partition 0 reports it as a finding
	}
	if err != nil {
		return 0, fmt.Errorf("scan: fetching partition 0's head root %q: %w", head.RootID, err)
	}
	if root == nil {
		return 0, nil
	}
	if rootSignatureDetail(*root, cfg.NotaryPubKey) != "" {
		return 0, nil // the scan of partition 0 reports it as a finding
	}
	if root.Root.GetPartition() != 0 {
		return 0, nil // signed for another partition; the head cross-check reports it
	}
	if !bytes.Equal(root.Root.GetRootHash(), head.RootHash) {
		return 0, nil // not the root the head names; the head cross-check reports it
	}
	pc := int64(root.Root.GetPartitionCount())
	hasPC := pc != 0
	if pc > maxAutoPartitions {
		return 0, fmt.Errorf("scan: attested partition_count %d exceeds the automatic limit of %d; pass --partitions explicitly", pc, maxAutoPartitions)
	}
	if pc < 1 {
		// The root is genuinely signed, so nothing later reports this: a real
		// root always carries a count >= 1. Returning 0 here would collapse the
		// scan to partition 0 alone with a clean exit -- the same silent guess
		// refused above for a missing or unusable head.
		what := "carries no partition_count"
		if hasPC {
			what = fmt.Sprintf("attests partition_count %d", pc)
		}
		return 0, fmt.Errorf("scan: partition 0's head root %q is validly signed but %s (a genuine root attests at least 1), so the partition count cannot be determined; pass --partitions explicitly", head.RootID, what)
	}
	return int(pc), nil
}

// defaultConcurrency is min(partitions, 2*GOMAXPROCS), at least 1.
func defaultConcurrency(partitions int) int {
	c := 2 * runtime.GOMAXPROCS(0)
	if partitions < c {
		c = partitions
	}
	if c < 1 {
		c = 1
	}
	return c
}

// scanPartitions runs the completeness scan over exactly cfg.Partitions.
func scanPartitions(ctx context.Context, cfg Config) (Result, error) {
	cfg.Partitions = dedupePartitions(cfg.Partitions)
	cfg.Progress.register(cfg.Partitions)
	concurrency := cfg.Concurrency
	if concurrency <= 0 {
		concurrency = defaultConcurrency(len(cfg.Partitions))
	}

	cfg.limits = planMemory(cfg.MaxMemoryBytes, concurrency, cfg.RootConcurrency)

	results := make([]partitionScan, len(cfg.Partitions))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(concurrency)
	for i, p := range cfg.Partitions {
		i, p := i, p
		g.Go(func() (err error) {
			defer recoverAsError(fmt.Sprintf("the scan of partition %d", p), &err)
			ps, err := scanOnePartition(gctx, cfg, p)
			if err != nil {
				return err
			}
			results[i] = ps
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return Result{}, err
	}

	byPartition := make(map[int]partitionScan, len(results))
	var maxPartCount int64
	for _, ps := range results {
		byPartition[ps.partition] = ps
		if ps.maxPartCount > maxPartCount {
			maxPartCount = ps.maxPartCount
		}
	}

	col := cfg.col
	var (
		partitionsOut  []PartitionSummary
		rootsWalked    int
		leavesCensused int
		nonLeafOffsets int64
		contentChecked int
	)

	for _, ps := range results {
		rootsWalked += ps.rootsWalked
		leavesCensused += ps.leavesCensused
		nonLeafOffsets += ps.nonLeafOffsets
		contentChecked += ps.recordsContentVerified
		var headAge *int64
		if ps.head != nil {
			a := cfg.TrustedNowMs - ps.head.HeadTs
			headAge = &a
		}
		partitionsOut = append(partitionsOut, PartitionSummary{
			HeadAgeMs:              headAge,
			Partition:              ps.partition,
			RootsWalked:            ps.rootsWalked,
			LeavesCensused:         ps.leavesCensused,
			Idle:                   ps.rootsWalked == 0 && ps.head != nil && !ps.tailFinding,
			HeadOutsideWindow:      ps.headOutsideWindow,
			NonLeafOffsets:         ps.nonLeafOffsets,
			RecordsContentVerified: ps.recordsContentVerified,
			ResumedFrom:            ps.resumedFrom,
			Restored:               ps.restored,
		})
	}

	// Hash algorithms are never mixed (verifier rule 6): within one chain the
	// per-root check already rejects a switch, and a deployment signs every
	// partition under one algorithm, so partitions that disagree are a finding too.
	var refAlg notaryv1.HashAlgorithm
	refPartition := 0
	for _, ps := range results {
		switch {
		case ps.hashAlg == notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED:
		case refAlg == notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED:
			refAlg, refPartition = ps.hashAlg, ps.partition
		case ps.hashAlg != refAlg:
			col.add(Finding{
				Kind: KindChain, Partition: ps.partition,
				Detail: fmt.Sprintf("partition %d's roots are signed under %s but partition %d's are signed under %s; mixing hash algorithms is rejected", ps.partition, ps.hashAlg, refPartition, refAlg),
			})
		}
	}

	// Step 6: partition_count coverage. Only evaluated within the requested
	// partition set -- a partition never asked for is out of scope, not a
	// finding.
	// Iterates the requested partitions (not just [0, maxPartCount)): when
	// the whole window is wiped no root attests a partition_count, so
	// maxPartCount can be 0 and a count-bounded loop would never run.
	var notes []string
	if cfg.maxHeadAge() == 0 {
		notes = append(notes, "head freshness was not checked (--max-head-age 0): a rolled-back head, and the tail it hides, would not be reported")
	}
	for _, ps := range results {
		notes = append(notes, ps.notes...)
	}
	var (
		probed      bool
		probedCount int
		err         error
	)
	seen := make(map[int]bool, len(cfg.Partitions))
	for _, pi := range cfg.Partitions {
		if seen[pi] {
			continue
		}
		seen[pi] = true
		ps, ok := byPartition[pi]
		if !ok || ps.rootsWalked > 0 || ps.enumerationFailed || ps.headMalformed {
			continue // enumerationFailed / headMalformed: already reported as a finding
		}
		// A head whose own notary_ts_to falls INSIDE [FromTS, ToTS) is not
		// idle -- it proves a root WAS anchored in this exact window, and
		// EnumerateRootsInWindow just returned zero for it: a whole-window
		// wipe. Only a head genuinely outside the window is idle here.
		// Head-pointer lag cannot explain it: the head's notary_ts_to is the
		// timestamp of the root it names, so that root lies inside the window.
		if ps.head != nil {
			if ps.head.NotaryTsTo < cfg.FromTS || ps.head.NotaryTsTo >= cfg.ToTS {
				continue // idle, not a drop
			}
			col.add(Finding{
				Kind: KindPartitionCoverage, Partition: pi,
				Detail: fmt.Sprintf("partition %d has zero roots in-window, but its own anchor-head (root_id=%s) reports notary_ts_to=%d inside the requested window [%d,%d) -- a root WAS anchored here and is now missing from enumeration: whole-window wipe", pi, ps.head.RootID, ps.head.NotaryTsTo, cfg.FromTS, cfg.ToTS),
			})
			continue
		}
		if int64(pi) < maxPartCount {
			col.add(Finding{
				Kind: KindPartitionCoverage, Partition: pi,
				Detail: fmt.Sprintf("partition %d has zero roots in-window and no anchor-head at all, while partition_count=%d is attested by other roots in this scan -- whole-partition drop (or a partition added so recently it has not yet sealed its first root; see the documented partition_count staleness bound)", pi, maxPartCount),
			})
			continue
		}
		// No roots and no head, and no root walked in this run attests a count
		// covering it. With an explicit partition list nothing else may have
		// attested a count at all, so take it from partition 0's verified head:
		// otherwise a partition whose roots and head were all removed would pass
		// as "never anchored". If the count cannot be established the scan ends
		// with an error rather than a clean result.
		if !probed {
			probedCount, err = probePartitionCount(ctx, cfg)
			if err != nil {
				return Result{}, fmt.Errorf("scan: partition %d has no roots and no anchor head, and the partition count that would show whether it should: %w", pi, err)
			}
			probed = true
		}
		if probedCount == 0 && !slices.Contains(cfg.Partitions, 0) {
			// Partition 0 is not scanned, so nothing else would report why its
			// head root gave no count; a clean result here would be a guess.
			return Result{}, fmt.Errorf("scan: partition %d has no roots and no anchor head, and partition 0's head root is unusable (missing, ambiguous, mis-signed or not the root the head names), so the partition count cannot be determined; include partition 0 in --partitions to have it reported", pi)
		}
		if int64(pi) < int64(probedCount) {
			col.add(Finding{
				Kind: KindPartitionCoverage, Partition: pi,
				Detail: fmt.Sprintf("partition %d has zero roots in-window and no anchor-head at all, while partition 0's verified head attests partition_count=%d -- whole-partition drop (or a partition added so recently it has not yet sealed its first root; see the documented partition_count staleness bound)", pi, probedCount),
			})
			continue
		}
		// Not covered by any attested partition_count: not evidence of
		// tampering (mistyped partition number).
		notes = append(notes, fmt.Sprintf("partition %d has never anchored: no roots in-window, no anchor-head, and the attested partition_count (%d) does not cover it (mistyped partition number?)", pi, probedCount))
	}

	// Idle is decided after step 6: a partition for which step 6 raised a
	// partition-coverage finding (whole-window wipe) is not idle.
	for i := range partitionsOut {
		if col.covered[partitionsOut[i].Partition] {
			partitionsOut[i].Idle = false
		}
	}

	var unscanned []int
	for pi := 0; int64(pi) < maxPartCount; pi++ {
		if !seen[pi] {
			unscanned = append(unscanned, pi)
		}
	}

	result := Result{
		AttestedPartitionCount: maxPartCount,
		UnscannedPartitions:    unscanned,
		PartitionsWalked:       len(cfg.Partitions),
		RootsWalked:            rootsWalked,
		LeavesCensused:         leavesCensused,
		ContentVerified:        !cfg.SkipContent,
		RecordsContentVerified: contentChecked,
		NonLeafOffsets:         nonLeafOffsets,
		VerdictTier:            cfg.Anchor.Tier(),
		Partitions:             partitionsOut,
		Findings:               col.keptSorted(),
		FindingsTotal:          col.total,
		FindingsByKind:         col.byKind,
		FindingsTruncated:      col.total > len(col.kept),
		Pinpointed:             col.firstPin,
		Notes:                  notes,
	}
	if cfg.Checkpoint != nil {
		result.CheckpointPath = cfg.Checkpoint.Path()
		result.Resumed = cfg.Checkpoint.Resumed()
		result.Segments = cfg.Checkpoint.segments()
	}
	if col.total > 0 {
		result.ExitCode = 2
	}
	if col.err != nil {
		// The findings sink failed. Keep what the scan knows: a finding is
		// always exit 2, however the report could not be written.
		result.Aborted = col.total > 0
		return result, fmt.Errorf("scan: writing findings: %w", col.err)
	}
	return result, nil
}
