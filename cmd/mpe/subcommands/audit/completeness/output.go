//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/manetu/policyengine/internal/cli/verifyio"

	"github.com/manetu/policyengine/internal/audit/scan"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// mustFprintln writes to w and discards the error. w is stdout/stderr in
// practice, where a write failure is unactionable and would otherwise trip
// errcheck at every call site in this file.
func mustFprintln(w io.Writer, a ...interface{}) {
	_, _ = fmt.Fprintln(w, a...)
}

// mustFprintf is mustFprintln's formatted counterpart.
func mustFprintf(w io.Writer, format string, a ...interface{}) {
	_, _ = fmt.Fprintf(w, format, a...)
}

// printResult renders result's summary, per-partition tally, and (on a
// discrepancy) every finding, ending in the same single, unambiguous
// trailing RESULT: line convention mpe audit bundle verify uses so both
// subcommands stay script-parseable the same way.
func printResult(w io.Writer, result scan.Result) {
	mustFprintf(w, "Anchor tier: %s\n", verifyio.Sanitize(result.VerdictTier))
	if result.AllPartitions {
		mustFprintf(w, "Partitions: all (0..%d, from the notary's signed partition_count)\n", result.PartitionsWalked-1)
	}
	if result.StoppedEarly {
		mustFprintln(w, "STOPPED EARLY (--fail-fast): the scan ended at its first finding, so the window was not fully scanned and every count below is a lower bound")
	}
	if result.Aborted {
		mustFprintln(w, "ABORTED: the scan ended on an error before the window was fully scanned; the findings below were already raised and every count is a lower bound")
	}
	if result.Resumed {
		printResumed(w, result)
	}
	mustFprintf(w, "Partitions walked: %d, roots walked: %d, leaves counted: %d\n",
		result.PartitionsWalked, result.RootsWalked, result.LeavesCensused)
	if result.ContentVerified {
		mustFprintf(w, "Records content-verified: %d\n", result.RecordsContentVerified)
	} else {
		mustFprintln(w, "CONTENT NOT VERIFIED (--skip-content): this scan attests record existence only, not that stored record content is intact")
	}
	// Informational only: offsets with no leaf (non-record log entries,
	// refused or already-sealed records) are expected on a healthy deployment
	// and never affect the verdict or exit code.
	mustFprintf(w, "Non-leaf offsets (informational): %d\n", result.NonLeafOffsets)
	for _, p := range result.Partitions {
		state := ""
		if p.Idle {
			state = " (idle)"
		}
		switch {
		case p.Restored:
			state += " (verified by an earlier run, carried over from the checkpoint)"
		case p.ResumedFrom != nil:
			state += fmt.Sprintf(" (resumed after root %s, notary_ts_to=%d; earlier roots verified by an earlier run)", verifyio.Sanitize(p.ResumedFrom.RootID), p.ResumedFrom.NotaryTsTo)
		}
		mustFprintf(w, "  partition %d: %d roots, %d leaves%s\n", p.Partition, p.RootsWalked, p.LeavesCensused, state)
		if p.HeadAgeMs != nil {
			mustFprintf(w, "    head age (informational): %s\n", (time.Duration(*p.HeadAgeMs) * time.Millisecond).Round(time.Second))
		}
		if p.HeadOutsideWindow {
			mustFprintf(w, "    Note (informational): partition %d: head outside window; trailing edge checked against the first root after the window\n", p.Partition)
		}
	}

	// Advisory coverage line: never a finding, never affects the exit code.
	// partition_count is learned only from roots in the requested partitions
	// and may be stale for a recently added partition.
	if result.AttestedPartitionCount > 0 {
		mustFprintf(w, "Note (informational): partitions requested: %d vs attested partition_count: %d; unscanned: %v\n",
			result.PartitionsWalked, result.AttestedPartitionCount, result.UnscannedPartitions)
	} else {
		mustFprintf(w, "Note (informational): partitions requested: %d; no attested partition_count (every requested partition is idle or empty), so coverage of the full partition set is unknown\n",
			result.PartitionsWalked)
	}

	for _, n := range result.Notes {
		mustFprintf(w, "Note (informational): %s\n", verifyio.Sanitize(n))
	}

	if findingsTotal(result) == 0 {
		if !result.ContentVerified {
			mustFprintln(w, "RESULT: OK, EXISTENCE ONLY -- content not verified (exit 0)")
			return
		}
		mustFprintln(w, "RESULT: OK (exit 0)")
		return
	}

	mustFprintln(w, "Findings:")
	for _, f := range result.Findings {
		pinpoint := ""
		if f.Offset != nil && f.LeafIndex != nil {
			pinpoint = fmt.Sprintf(", offset=%d, leaf_index=%d", *f.Offset, *f.LeafIndex)
		}
		recordID := ""
		if f.RecordID != "" {
			recordID = fmt.Sprintf(", record_id=%s", verifyio.Sanitize(f.RecordID))
		}
		mustFprintf(w, "  [%s] partition=%d, root_id=%s%s%s: %s\n",
			f.Kind, f.Partition, verifyio.Sanitize(f.RootID), pinpoint, recordID, verifyio.Sanitize(f.Detail))
	}
	if total := findingsTotal(result); total > len(result.Findings) {
		mustFprintf(w, "  ... %d more finding(s) not shown (kept in memory: %d)%s; by kind: %s\n",
			total-len(result.Findings), len(result.Findings), findingsOutHint(), kindTally(result.FindingsByKind))
	}
	mustFprintf(w, "RESULT: FAILED (exit %d)\n", result.ExitCode)
}

// printResumed labels a resumed scan and lists its segments: the verdict
// below combines every run's, not just this one's.
func printResumed(w io.Writer, result scan.Result) {
	mustFprintf(w, "RESUMED scan (checkpoint %s): the figures and verdict below combine %d runs\n", verifyio.Sanitize(result.CheckpointPath), len(result.Segments))
	for i, s := range result.Segments {
		outcome := s.Outcome
		if i == len(result.Segments)-1 {
			outcome = "this run"
		}
		out := ""
		if s.FindingsOut != "" {
			out = ", findings stream " + verifyio.Sanitize(s.FindingsOut)
		}
		mustFprintf(w, "  run %d: started %s, %s%s\n", s.Run, formatMillis(s.StartedMs), outcome, out)
	}
	mustFprintln(w, "  Findings raised by earlier runs count toward the totals but are listed only in those runs' findings streams.")
}

// findingsTotal is Result.FindingsTotal, falling back to the retained count
// for a Result built without the totals.
func findingsTotal(r scan.Result) int {
	if r.FindingsTotal > len(r.Findings) {
		return r.FindingsTotal
	}
	return len(r.Findings)
}

func findingsOutHint() string { return "; use --findings-out FILE.ndjson to record them all" }

func kindTally(m map[string]int) string {
	kinds := make([]string, 0, len(m))
	for k := range m {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s=%d", verifyio.Sanitize(k), m[k]))
	}
	return strings.Join(parts, ", ")
}

// buildCounterExample re-enumerates finding.Partition's window to recover
// the signed root -- and, when available, its predecessor, so
// BuildCounterExampleBundle can embed it for a recursive chain re-check --
// that scan.Result no longer carries once reduced from a live scan to a
// summary. The embedded records are re-fetched
// (scan.BuildCounterExampleRecords): a "record-content" finding whose stored
// bytes decoded carries the modified bytes with the anchored leaf hash and a
// genuine inclusion proof, so `mpe audit bundle verify` re-derives the leaf-hash
// mismatch itself; a duplicate-id "record-existence" finding carries every
// divergent leaf. For every other finding there are no records: a
// "batch-density" finding's bundle proves the batch's inclusion is
// untrustworthy without asserting which specific record was at fault, and an
// absent (or absent/undecodable "record-content") record's bundle names the id
// in requested_ids, so the verifier reports it as missing -- all honest,
// re-verifiable outcomes per BuildCounterExampleBundle's own doc comment.
//
// The anchored roots embedded here are the signed envelopes exactly as the
// anchor stores them, so the bundle passes `mpe audit bundle verify`'s root signature
// check without asking the audited system for anything.
func buildCounterExample(ctx context.Context, anchor scan.AnchorClient, notary *scan.NotaryClient, fromTS, toTS int64, finding scan.Finding) (*notaryv1.VerificationBundle, error) {
	root, prevRoot, err := findRootInWindow(ctx, anchor, finding, fromTS, toTS)
	if err != nil {
		return nil, err
	}
	anchorRef, err := anchor.AnchorRef(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("fetching the anchor ref for root %q: %w", finding.RootID, err)
	}
	// The scan does not retain record bytes; fetch them now for the one
	// finding being bundled. A failed re-fetch degrades to a proof of absent
	// content rather than losing the bundle.
	records, err := scan.BuildCounterExampleRecords(ctx, notary, finding, root)
	if err != nil {
		return nil, err
	}
	return scan.BuildCounterExampleBundle(finding, root, prevRoot, anchorRef, records)
}

// findRootInWindow streams finding.Partition's window until it reaches the
// finding's root, returning it and its predecessor. It stops there, so only the
// roots up to the finding are read, and holds just two roots however large the
// window is.
func findRootInWindow(ctx context.Context, anchor scan.AnchorClient, finding scan.Finding, fromTS, toTS int64) (scan.EnumeratedRoot, *scan.EnumeratedRoot, error) {
	it, err := anchor.EnumerateRootsInWindow(ctx, finding.Partition, fromTS, toTS)
	if err != nil {
		return scan.EnumeratedRoot{}, nil, fmt.Errorf("re-fetching partition %d's roots: %w", finding.Partition, err)
	}
	// Chain order, as the scan checked them: raw listing order can differ for
	// roots sharing a notary_ts_to, which would pick the wrong predecessor.
	it = scan.OrderRootsByChain(it, finding.Partition)
	defer func() { _ = it.Close() }()
	var prev *scan.EnumeratedRoot
	for {
		r, ok, err := it.Next(ctx)
		if err != nil {
			return scan.EnumeratedRoot{}, nil, fmt.Errorf("re-fetching partition %d's roots: %w", finding.Partition, err)
		}
		if !ok {
			return scan.EnumeratedRoot{}, nil, fmt.Errorf("root %q is no longer present in partition %d's window (anchor state changed since the scan ran)", finding.RootID, finding.Partition)
		}
		if r.RootID == finding.RootID {
			return r, prev, nil
		}
		cp := r
		prev = &cp
	}
}

// writeCounterExample builds and writes finding's counter-example bundle to
// built.outputPath. A failure here (e.g. the anchor's state moved on since
// the scan ran, or the output path is unwritable) is reported as a warning,
// not an exit-3 error: the scan itself already completed and its exit code
// (2) must still reflect the genuine discrepancy it found, with or without
// a portable artifact to go with it.
func writeCounterExample(ctx context.Context, built *builtConfig, out *reservedOutput, finding scan.Finding) error {
	bundle, err := buildCounterExample(ctx, built.anchor, built.scanCfg.Notary, built.scanCfg.FromTS, built.scanCfg.ToTS, finding)
	if err != nil {
		return fmt.Errorf("failed to build counter-example bundle: %w", err)
	}
	if err := out.Write(bundle); err != nil {
		return fmt.Errorf("failed to write counter-example bundle to %s: %w", built.outputPath, err)
	}
	return nil
}

// jsonResult is the --format=json document: one object carrying the whole
// final result. Findings is only the in-memory sample (see findings_truncated);
// findings_total and findings_by_kind always cover every finding.
type jsonResult struct {
	Result                 string          `json:"result"`
	ExitCode               int             `json:"exit_code"`
	WindowFromMs           int64           `json:"window_from_ms"`
	WindowToMs             int64           `json:"window_to_ms"`
	AnchorTier             string          `json:"anchor_tier"`
	AllPartitions          bool            `json:"all_partitions"`
	PartitionsWalked       int             `json:"partitions_walked"`
	RootsWalked            int             `json:"roots_walked"`
	LeavesCensused         int             `json:"leaves_censused"`
	ContentVerified        bool            `json:"content_verified"`
	RecordsContentVerified int             `json:"records_content_verified"`
	NonLeafOffsets         int64           `json:"non_leaf_offsets"`
	AttestedPartitionCount int64           `json:"attested_partition_count"`
	UnscannedPartitions    []int           `json:"unscanned_partitions"`
	Partitions             []jsonPartition `json:"partitions"`
	Notes                  []string        `json:"notes"`
	FindingsTotal          int             `json:"findings_total"`
	FindingsByKind         map[string]int  `json:"findings_by_kind"`
	FindingsTruncated      bool            `json:"findings_truncated"`
	Findings               []scan.Finding  `json:"findings"`
	StoppedEarly           bool            `json:"stopped_early"`
	Aborted                bool            `json:"aborted"`
	Resumed                bool            `json:"resumed"`
	Checkpoint             string          `json:"checkpoint,omitempty"`
	Segments               []jsonSegment   `json:"segments,omitempty"`
	FindingsOut            string          `json:"findings_out,omitempty"`
	CounterExample         string          `json:"counter_example,omitempty"`
}

type jsonSegment struct {
	Run         int    `json:"run"`
	StartedMs   int64  `json:"started_ms"`
	EndedMs     int64  `json:"ended_ms,omitempty"`
	Outcome     string `json:"outcome"`
	FindingsOut string `json:"findings_out,omitempty"`
}

type jsonPartition struct {
	Partition              int    `json:"partition"`
	RootsWalked            int    `json:"roots_walked"`
	LeavesCensused         int    `json:"leaves_censused"`
	Idle                   bool   `json:"idle"`
	HeadOutsideWindow      bool   `json:"head_outside_window"`
	HeadAgeMs              *int64 `json:"head_age_ms,omitempty"`
	NonLeafOffsets         int64  `json:"non_leaf_offsets"`
	RecordsContentVerified int    `json:"records_content_verified"`
	// ResumedAfterRoot is set when the partition continued after that root of
	// an earlier run; Restored when the whole partition came from one.
	ResumedAfterRoot string `json:"resumed_after_root,omitempty"`
	ResumedAfterTsTo int64  `json:"resumed_after_notary_ts_to,omitempty"`
	Restored         bool   `json:"restored,omitempty"`
}

// printJSONResult writes the final result as a single JSON object on w.
func printJSONResult(w io.Writer, built *builtConfig, r scan.Result, counterExample string) error {
	verdict := "failed"
	switch {
	case findingsTotal(r) == 0 && r.ContentVerified:
		verdict = "ok"
	case findingsTotal(r) == 0:
		verdict = "ok_existence_only"
	}
	out := jsonResult{
		Result: verdict, ExitCode: r.ExitCode,
		WindowFromMs: built.scanCfg.FromTS, WindowToMs: built.scanCfg.ToTS,
		AnchorTier: r.VerdictTier, AllPartitions: r.AllPartitions,
		PartitionsWalked: r.PartitionsWalked, RootsWalked: r.RootsWalked, LeavesCensused: r.LeavesCensused,
		ContentVerified: r.ContentVerified, RecordsContentVerified: r.RecordsContentVerified,
		NonLeafOffsets: r.NonLeafOffsets, AttestedPartitionCount: r.AttestedPartitionCount,
		UnscannedPartitions: nonNil(r.UnscannedPartitions), Notes: nonNil(r.Notes),
		Partitions:    make([]jsonPartition, 0, len(r.Partitions)),
		FindingsTotal: findingsTotal(r), FindingsByKind: r.FindingsByKind,
		FindingsTruncated: findingsTotal(r) > len(r.Findings),
		Findings:          nonNil(r.Findings),
		FindingsOut:       built.findingsOut, CounterExample: counterExample,
	}
	if out.FindingsByKind == nil {
		out.FindingsByKind = map[string]int{}
	}
	for _, p := range r.Partitions {
		jp := jsonPartition{
			Partition: p.Partition, RootsWalked: p.RootsWalked, LeavesCensused: p.LeavesCensused, Idle: p.Idle,
			HeadOutsideWindow: p.HeadOutsideWindow, HeadAgeMs: p.HeadAgeMs, NonLeafOffsets: p.NonLeafOffsets,
			RecordsContentVerified: p.RecordsContentVerified, Restored: p.Restored,
		}
		if p.ResumedFrom != nil {
			jp.ResumedAfterRoot, jp.ResumedAfterTsTo = p.ResumedFrom.RootID, p.ResumedFrom.NotaryTsTo
		}
		out.Partitions = append(out.Partitions, jp)
	}
	out.StoppedEarly = r.StoppedEarly
	out.Aborted = r.Aborted
	out.Resumed, out.Checkpoint = r.Resumed, r.CheckpointPath
	for _, s := range r.Segments {
		out.Segments = append(out.Segments, jsonSegment(s))
	}
	// Findings carry text fetched from the anchor and the notary, so escape what
	// encoding/json leaves raw (DEL, C1 controls, bidi overrides).
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	_, err := io.WriteString(w, verifyio.EscapeJSONUnprintable(buf.String()))
	return err
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
