//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

// This file implements steps 7 and 8, checks: batch density (recomputing a
// root from its leaves) and record existence and content, retention-floor-
// aware.
// See doc.go for the map of steps to files.

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/manetu/policyengine/internal/audit/auditcore"
)

// leafGroups indexes one root's leaves by their (advisory, non-unique) id.
type leafGroups struct {
	ids []string // distinct ids in first-seen order
	// groups holds every leaf sharing an id, sorted by LeafIndex.
	groups map[string][]LeafRow
	// firstByID maps an id to its representative (first-by-index) leaf, used
	// for reconcile findings and for the identical-hash case.
	firstByID map[string]LeafRow
	// divergent marks ids whose leaves do not all share one hash.
	divergent map[string]bool
}

// groupLeavesByID groups leaves by id. Ids are advisory and NOT unique (a
// resubmitted record reuses one), and they are not part of the positioned leaf
// hash, so the id is only a fetch key: every leaf is verified by its
// LeafIndex. Leaves sharing an id are grouped; each distinct id is requested
// once.
func groupLeavesByID(leaves []LeafRow) leafGroups {
	lg := leafGroups{
		ids:       make([]string, 0, len(leaves)),
		groups:    make(map[string][]LeafRow, len(leaves)),
		divergent: make(map[string]bool),
	}
	for _, l := range leaves {
		if _, ok := lg.groups[l.ID]; !ok {
			lg.ids = append(lg.ids, l.ID)
		}
		lg.groups[l.ID] = append(lg.groups[l.ID], l)
	}
	lg.firstByID = make(map[string]LeafRow, len(lg.groups))
	for id, g := range lg.groups {
		sort.SliceStable(g, func(i, j int) bool { return g[i].LeafIndex < g[j].LeafIndex })
		lg.firstByID[id] = g[0]
		for _, l := range g[1:] {
			if l.LeafHashB64 != g[0].LeafHashB64 {
				lg.divergent[id] = true
			}
		}
	}
	return lg
}

// verifyRootLeaves is steps 7-8 for one non-heartbeat root, run against its
// prefetched responses: batch density, then each leaf's record existence and
// content.
//
// Spec: audit-integrity-spec, "Completeness scan", step 7 (batch density; recompute).
func verifyRootLeaves(cfg Config, partition int, ps *partitionScan, root EnumeratedRoot, f *rootFetch) error {
	defer f.release() // stop the chunk producer however this returns
	if f.err != nil {
		return f.err
	}
	ps.leavesCensused += len(f.leaves)
	cfg.Progress.censused(partition, len(f.leaves))
	defer func() {
		cfg.Progress.leafRootDone(partition, root.Root.GetNotaryTsTo())
	}()
	if !f.densityOK {
		ps.add(Finding{
			Kind: KindBatchDensity, Partition: partition, RootID: root.RootID,
			Detail: f.densityMsg,
		})
		return nil
	}
	if len(f.leaves) == 0 {
		return nil
	}
	// Authorized absence is decided HERE, from the anchored root's own
	// notary_ts_to and retention policy and the verifier's trusted clock --
	// never from the notary proxy's authorized_absent answer, which comes
	// from the system being audited. true: the root is still inside its
	// retention window, so every record must be present; false: the floor
	// has passed, absence is expected (the operator's lifecycle rules delete
	// records after the retention period); nil: the policy (or the
	// timestamp) is unusable, so fail closed.
	withinRetention := auditcore.RootFloorOK(root.Root, cfg.TrustedNowMs)
	noteDuplicateIDs(ps, partition, f.lg)
	raiseDivergentIDs(ps, partition, root.RootID, f.lg)
	if f.stream == nil {
		return nil
	}
	seen := 0
	for c := range f.stream {
		if c.err != nil {
			return c.err
		}
		seen += len(c.chunk)
		checkExistenceChunk(cfg, partition, ps, root, f.lg, c.chunk, c.rows, withinRetention)
	}
	// The producer closes the stream on completion and on cancellation alike.
	// A root whose ids were not all received was NOT verified: fail rather than
	// let an interrupted scan count it (and checkpoint past it) as clean.
	if seen != len(f.lg.ids) {
		return fmt.Errorf("scan: partition %d: record-existence stream for root %q ended after %d of %d records: %w",
			partition, root.RootID, seen, len(f.lg.ids), context.Canceled)
	}
	return nil
}

// checkExistenceChunk reconciles one record-existence response against the
// ids requested in the chunk and checks each found record's reported leaf hash and
// content against its anchored leaf.
//
// Spec: audit-integrity-spec, "Completeness scan", step 8 (record existence).
func checkExistenceChunk(cfg Config, partition int, ps *partitionScan, root EnumeratedRoot, lg leafGroups, chunk []string, rows []RecordExistenceRow, withinRetention *bool) {
	// Reconcile against the requested ids: the response is
	// streamed NDJSON, so a body truncated at a line boundary
	// parses cleanly and an omitted row would otherwise be a
	// silent pass.
	pending := make(map[string]struct{}, len(chunk))
	for _, id := range chunk {
		pending[id] = struct{}{}
	}
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if _, isPending := pending[row.ID]; !isPending {
			// These describe the proxy's response, not a sealed record going
			// missing, so they are their own kind and are never pinpointed: a
			// counter-example would claim a record is absent when the id is not
			// in this root at all (unrequested) or the record exists and was
			// merely answered twice (duplicate).
			f := Finding{
				Kind: KindExistenceResponse, Partition: partition, RootID: root.RootID,
				RecordID: row.ID,
				Detail:   "record-existence response contains a row for an id that was not requested in this chunk",
			}
			if _, dup := seen[row.ID]; dup {
				leaf := lg.firstByID[row.ID]
				offset := leaf.Seq
				leafIndex := leaf.LeafIndex
				f.Offset, f.LeafIndex = &offset, &leafIndex
				f.Detail = "record-existence response contains a duplicate row for this id"
			}
			ps.add(f)
			continue
		}
		delete(pending, row.ID)
		seen[row.ID] = struct{}{}
		if row.Found {
			checkFoundRow(cfg, partition, ps, root, lg, row)
			continue
		}
		if withinRetention != nil && !*withinRetention {
			continue // retention floor passed: expected deletion, not a tamper signal
		}
		leaf := lg.firstByID[row.ID]
		offset := leaf.Seq
		leafIndex := leaf.LeafIndex
		detail := "record is absent from the record store but still inside the retention window"
		if withinRetention == nil {
			detail = "record is absent from the record store and its authorized absence could not be determined (the anchored root's retention or notary_ts_to is unusable) -- fails closed"
		}
		ps.add(Finding{
			Kind: KindRecordExistence, Partition: partition, RootID: root.RootID,
			Offset: &offset, LeafIndex: &leafIndex, RecordID: row.ID,
			Detail: detail,
		})
	}
	for _, id := range chunk {
		if _, missing := pending[id]; !missing {
			continue
		}
		delete(pending, id) // ids repeated within a chunk report once
		leaf := lg.firstByID[id]
		offset := leaf.Seq
		leafIndex := leaf.LeafIndex
		ps.add(Finding{
			Kind: KindRecordExistence, Partition: partition, RootID: root.RootID,
			Offset: &offset, LeafIndex: &leafIndex, RecordID: id,
			Detail: "record-existence response omitted a row for a requested id (short read or withheld row)",
		})
	}
}

// checkFoundRow checks a record the proxy reported as found: it compares the
// leaf hash the proxy reports for it with the anchored leaf and, unless content
// checks are skipped, hashes the stored bytes against the same leaf hash.
//
// leaf.LeafHashB64 is already folded into the anchor-verified Merkle recompute.
// The reported hash comes from the proxy's own leaf index, so comparing it only
// shows that the proxy's two answers (/leaves and record-existence) agree; the
// content check is what ties the stored bytes to the anchored root. An empty or
// mismatching reported leaf hash is a finding.
//
// Spec: audit-integrity-spec, "Completeness scan", step 8 (record existence and content).
func checkFoundRow(cfg Config, partition int, ps *partitionScan, root EnumeratedRoot, lg leafGroups, row RecordExistenceRow) {
	leaf := lg.firstByID[row.ID]
	cfg.Progress.recordVerified(partition, len(row.RecordPBGzB64))
	if lg.divergent[row.ID] {
		// Several leaves share this id with different hashes: the divergence is
		// already a finding (raiseDivergentIDs), and one stored row cannot
		// satisfy them all. Content is still checked against the leaf the row's
		// own hash names, when it names one.
		matched := false
		for _, l := range lg.groups[row.ID] {
			if row.LeafHashB64 != "" && row.LeafHashB64 == l.LeafHashB64 {
				leaf, matched = l, true
			}
		}
		if matched && !cfg.SkipContent {
			if f := checkRecordContent(root.Root.GetHashAlg(), row, leaf, partition, root.RootID); f != nil {
				ps.add(*f)
			}
		}
		return
	}
	// An oversized row carries only an id, so its missing leaf hash says nothing
	// about the reported one; the content check below reports it, once.
	if !row.Oversized && (row.LeafHashB64 == "" || row.LeafHashB64 != leaf.LeafHashB64) {
		offset := leaf.Seq
		leafIndex := leaf.LeafIndex
		// The record is reported present, so this is about the proxy's answers,
		// not an absence: a pinpointed counter-example would claim the record
		// is missing.
		ps.add(Finding{
			Kind: KindExistenceResponse, Partition: partition, RootID: root.RootID,
			Offset: &offset, LeafIndex: &leafIndex, RecordID: row.ID,
			Detail: "record reported found but its leaf_hash_b64 is missing or differs from the anchor-verified /leaves hash -- the notary's answers for this record disagree",
		})
	}
	// Content: hash the stored record bytes locally and compare with the same
	// anchor-verified leaf hash. The leaf-hash comparison above cannot see an edit
	// to the bytes themselves.
	if !cfg.SkipContent {
		if f := checkRecordContent(root.Root.GetHashAlg(), row, leaf, partition, root.RootID); f != nil {
			ps.add(*f)
		} else {
			ps.recordsContentVerified++
		}
		return
	}
	// Content was not requested, so no row has any reason to be large: one that
	// is has been padded or substituted, and nothing else would report it.
	if row.Oversized {
		offset, leafIndex := leaf.Seq, leaf.LeafIndex
		ps.add(Finding{
			Kind: KindExistenceResponse, Partition: partition, RootID: root.RootID,
			Offset: &offset, LeafIndex: &leafIndex, RecordID: row.ID,
			Detail: fmt.Sprintf("record row exceeds %d bytes on the wire although content was not requested -- not a plausible existence row (padded or substituted)", maxExistenceLineBytes),
		})
	}
}

// noteDuplicateIDs records, for every id sealed at several positions with the
// SAME leaf hash, an informational note. That is benign: a producer that retries
// a failed write can legitimately seal the same record twice, at two offsets.
// It never raises a finding and never changes the exit code. The leaves are
// counted as positions (Result.LeavesCensused), while the record is fetched and
// content-checked once per distinct id.
func noteDuplicateIDs(ps *partitionScan, partition int, lg leafGroups) {
	for _, id := range lg.ids {
		g := lg.groups[id]
		if len(g) < 2 || lg.divergent[id] {
			continue
		}
		offsets := make([]string, len(g))
		for i, l := range g {
			offsets[i] = fmt.Sprint(l.Seq)
		}
		ps.addNote(fmt.Sprintf("partition %d: record %q appears at %d positions (offsets %s); identical content", partition, id, len(g), strings.Join(offsets, ", ")))
	}
}

// raiseDivergentIDs raises a record-existence finding for every id sealed at
// several positions with DIFFERENT leaf hashes. Unlike a benign retry, that is
// the signature of a relabelled or substituted record (or a deleted record whose
// id was reused), so it fails the scan and is pinpointable: the finding names
// every divergent leaf index, and the counter-example bundle carries the
// positions' leaves with their inclusion proofs.
func raiseDivergentIDs(ps *partitionScan, partition int, rootID string, lg leafGroups) {
	for _, id := range lg.ids {
		if !lg.divergent[id] {
			continue
		}
		var idx []string
		var leafIdx []int64
		for _, l := range lg.groups[id] {
			idx = append(idx, fmt.Sprintf("%d", l.LeafIndex))
			leafIdx = append(leafIdx, l.LeafIndex)
		}
		first := lg.firstByID[id]
		offset, leafIndex := first.Seq, first.LeafIndex
		ps.add(Finding{
			Kind: KindRecordExistence, Partition: partition, RootID: rootID,
			Offset: &offset, LeafIndex: &leafIndex, RecordID: id, DivergentLeaves: leafIdx,
			Detail: fmt.Sprintf("duplicate id with divergent leaf hashes at leaf indexes [%s]: the same record id is sealed with different content at several positions (relabelling or substitution, or a deleted record whose id was reused); only one record is served for the id, so the other leaf(s) cannot be matched to any stored record", strings.Join(idx, ", ")),
		})
	}
}
