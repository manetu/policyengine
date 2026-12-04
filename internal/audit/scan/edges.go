//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

// This file implements steps 2 and 5: the leading-edge check (the predecessor
// of the first root in the window) and the trailing-edge check (the first
// root at or after the window end), which catch roots deleted at either end
// of a window.
// See doc.go for the map of steps to files.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
)

// checkLeadingEdge examines the predecessor of the oldest enumerated root
// (both tiers; the immudb chain walk stops at the window floor without
// verifying it, so this is the only check on that root). A genesis root (empty
// prev_root_id) needs no fetch. Otherwise the predecessor is fetched via the
// per-root-id index: if it is missing, or
// its hash disagrees with the first root's prev_root_hash, or its
// notary_ts_to is inside the window (so it should have been enumerated), that
// is a finding; a predecessor before FromTS with a matching hash yields a
// benign "leading edge verified" note.
//
// Spec: audit-integrity-spec, "Completeness scan", step 2 (leading edge).
func checkLeadingEdge(ctx context.Context, cfg Config, partition int, first EnumeratedRoot) ([]Finding, string, error) {
	prevID := first.Root.GetPrevRootId()
	if prevID == "" {
		return nil, fmt.Sprintf("partition %d: leading edge is a genesis root (no predecessor)", partition), nil
	}
	mk := func(kind FindingKind, detail string) []Finding {
		return []Finding{{Kind: kind, Partition: partition, RootID: first.RootID, Detail: detail}}
	}
	pred, err := cfg.Anchor.FetchRoot(ctx, partition, prevID)
	if errors.Is(err, ErrAmbiguousRoot) {
		return mk(KindChain, fmt.Sprintf("leading-edge predecessor %q is ambiguous in the anchor: %v", prevID, err)), "", nil
	}
	if errors.Is(err, ErrMalformedRootKey) {
		return []Finding{malformedKeyFinding(partition, err)}, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("scan: partition %d: fetch of leading-edge predecessor %q failed: %w", partition, prevID, err)
	}
	if pred == nil {
		return mk(KindChain, fmt.Sprintf("leading-edge predecessor %q does not exist in the anchor -- root(s) deleted", prevID)), "", nil
	}
	// The predecessor gets the same trust checks as an in-window root: its
	// notary_ts_to decides leading-edge verification, so it must be signed.
	if d := rootSignatureDetail(*pred, cfg.NotaryPubKey); d != "" {
		return []Finding{{Kind: KindRootSignature, Partition: partition, RootID: prevID, Detail: "leading-edge predecessor: " + d}}, "", nil
	}
	if kd := keyTSMismatchDetail(*pred); kd != "" {
		return mk(KindListingMismatch, "leading-edge predecessor "+prevID+": "+kd), "", nil
	}
	proof, err := cfg.Anchor.VerifyAnchorProof(ctx, *pred, cfg.AnchorPubKey)
	if err != nil {
		return nil, "", fmt.Errorf("scan: partition %d: verify-anchor-proof failed for leading-edge predecessor %q: %w", partition, prevID, err)
	}
	var lapsed string
	if n, ok := wormLapsedNote(cfg, *pred, proof); ok {
		lapsed = "leading-edge predecessor " + n
	} else if !proof.OK {
		return []Finding{{Kind: KindAnchorProof, Partition: partition, RootID: prevID, Detail: "leading-edge predecessor: " + proof.Detail}}, "", nil
	}
	wantHash, gotHash := first.Root.GetPrevRootHash(), pred.Root.GetRootHash()
	if len(wantHash) == 0 || !bytes.Equal(wantHash, gotHash) {
		return mk(KindChain, fmt.Sprintf("chain link to leading-edge predecessor %q broken (root_hash mismatch)", prevID)), "", nil
	}
	if d := hashAlgMixDetail(first.Root, pred.Root); d != "" {
		return mk(KindChain, "leading-edge predecessor "+prevID+": "+d), "", nil
	}
	if d := tsOrderDetail(first.Root, pred.Root); d != "" {
		return mk(KindChain, "leading-edge predecessor "+prevID+": "+d), "", nil
	}
	ts := pred.Root.GetNotaryTsTo()
	if ts == 0 {
		return mk(KindChain, fmt.Sprintf("leading-edge predecessor %q carries no notary_ts_to", prevID)), "", nil
	}
	if ts >= cfg.FromTS {
		return mk(KindChain, fmt.Sprintf("leading-edge predecessor %q has notary_ts_to=%d inside the window (>= %d) but was not enumerated -- leading root(s) deleted", prevID, ts, cfg.FromTS)), "", nil
	}
	note := fmt.Sprintf("partition %d: leading edge verified (predecessor %q precedes the window)", partition, prevID)
	if lapsed != "" {
		note += "; " + lapsed
	}
	return nil, note, nil
}

// checkTrailingEdge mirrors checkLeadingEdge for the window's closing edge.
// The root list comes from a listing the immudb tier does not trust, so
// nothing else notices roots dropped from the end of the window (or the whole
// window). It runs whenever a root is listed at or after ToTS, wherever the
// (signed, but possibly lagging, replayed or rolled-back) head is: it locates the
// first root at or after ToTS through the tier's discovery index
// (AnchorClient.FirstRootAtOrAfter) and walks back via signed prev_root_id
// links (verifying each root's signature and anchor proof) until it reaches
// the root before ToTS. That root must be the last enumerated root or, when
// nothing was enumerated, precede FromTS.
//
// The walk never reads the head, with one exception: when the listing returns
// nothing and the head is at or after ToTS, the head's root is the fallback
// starting point (a defence against an index that hides later roots). A head
// older than the roots the listing shows is therefore never a finding: the
// head may lag the index, and a last enumerated root newer than the head is
// ordinary.
//
// A root the listing names as that first root is checked against its own signed
// partition and notary_ts_to (>= ToTS); a disagreement is a listing-mismatch
// finding, never a clean result.
//
// A walk that ends at some other root is a tail-truncation finding (roots were
// enumerated) or a partition-coverage finding (none were). With no head (deleted,
// or discarded by the caller as malformed or unauthentic), a root at or after the
// window's end is also a missing-head finding, and the walk still runs from that
// root. Where the head falls
// inside the window, step 5's head cross-check (checkTail) still applies on top
// of this walk.
//
// Spec: audit-integrity-spec, "Completeness scan", step 5 (trailing-edge check).
func checkTrailingEdge(ctx context.Context, cfg Config, partition int, last *EnumeratedRoot, head *AnchorPointer, addNote func(string)) ([]Finding, error) {
	start, err := cfg.Anchor.FirstRootAtOrAfter(ctx, partition, cfg.ToTS)
	if err != nil {
		var missing *IndexedRootMissingError
		if errors.As(err, &missing) {
			return []Finding{{Kind: KindChain, Partition: partition, RootID: missing.RootID,
				Detail: fmt.Sprintf("root %q is listed by the discovery index as following the window but does not exist in the anchor's verified store -- root deleted", missing.RootID)}}, nil
		}
		if errors.Is(err, ErrMalformedRootKey) {
			return []Finding{malformedKeyFinding(partition, err)}, nil
		}
		return nil, fmt.Errorf("scan: partition %d: trailing-edge lookup failed: %w", partition, err)
	}
	if start != nil {
		// The finder's answer comes from an unauthenticated listing; trust
		// only what the root itself signs.
		var parts []string
		if p := start.Root.GetPartition(); int64(p) != int64(partition) {
			parts = append(parts, fmt.Sprintf("signed partition=%d differs from partition %d", p, partition))
		}
		if ts := start.Root.GetNotaryTsTo(); ts < cfg.ToTS {
			parts = append(parts, fmt.Sprintf("signed notary_ts_to=%d is before the window end %d", ts, cfg.ToTS))
		}
		if kd := keyTSMismatchDetail(*start); kd != "" {
			parts = append(parts, kd)
		}
		if len(parts) > 0 {
			return []Finding{{Kind: KindListingMismatch, Partition: partition, RootID: start.RootID,
				Detail: fmt.Sprintf("the listing named root %q as the first root at or after the window's end, but ", start.RootID) + strings.Join(parts, "; ")}}, nil
		}
	}
	// A missing head is reported but does not end the check: deleting the head
	// pointer must not also hide roots withheld from the end of the window.
	var missingHead []Finding
	if head == nil {
		if start == nil {
			return nil, nil // nothing at or after the window's end, so nothing to contradict "never anchored"
		}
		missingHead = []Finding{{Kind: KindMissingHead, Partition: partition, RootID: start.RootID,
			Detail: fmt.Sprintf("partition %d has no anchor head, yet root %q exists at or after the window's end -- the head pointer (and the partition_count it attests) was deleted", partition, start.RootID)}}
	}
	walk, err := walkTrailingEdge(ctx, cfg, partition, last, head, start, addNote)
	if err != nil {
		return nil, err
	}
	return append(missingHead, walk...), nil
}

// walkTrailingEdge follows signed prev_root_id links from start (the first root
// at or after the window's end, or the head's root when the listing named none)
// back to the window and compares where it ends with the last enumerated root.
// start is nil only when head is not; with no head, start is always set.
func walkTrailingEdge(ctx context.Context, cfg Config, partition int, last *EnumeratedRoot, head *AnchorPointer, start *EnumeratedRoot, addNote func(string)) ([]Finding, error) {
	fromHead := false
	if start == nil {
		if head.NotaryTsTo < cfg.ToTS {
			return nil, nil // nothing listed at or after the window's end, and the head does not claim otherwise
		}
		fromHead = true
		r, err := cfg.Anchor.FetchRoot(ctx, partition, head.RootID)
		if errors.Is(err, ErrAmbiguousRoot) {
			return []Finding{{Kind: KindChain, Partition: partition, RootID: head.RootID,
				Detail: fmt.Sprintf("head root %q is ambiguous in the anchor: %v", head.RootID, err)}}, nil
		}
		if errors.Is(err, ErrMalformedRootKey) {
			return []Finding{malformedKeyFinding(partition, err)}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("scan: partition %d: fetch of head root %q failed: %w", partition, head.RootID, err)
		}
		if r == nil {
			return nil, nil // a head naming a missing root is reported by the head cross-check
		}
		start = r
	}

	kind := KindPartitionCoverage
	if last != nil {
		kind = KindTailTruncation
	}
	mk := func(k FindingKind, id, detail string) []Finding {
		return []Finding{{Kind: k, Partition: partition, RootID: id, Detail: detail}}
	}

	// The hop bound is the anchor's (a hop is a full-prefix listing on S3, one
	// verified read on immudb); see AnchorClient.MaxTrailingWalkSteps.
	maxSteps := cfg.Anchor.MaxTrailingWalkSteps()
	var child, pred *EnumeratedRoot
	cur := start
	visited := map[string]bool{}
	for steps := 0; ; steps++ {
		if steps > maxSteps {
			id := cur.RootID
			return mk(KindListingMismatch, id, fmt.Sprintf("trailing-edge walk exceeded %d prev_root_id hops without reaching the window's end; the discovery index and the prev_root_id chain have diverged too far to reconcile", maxSteps)), nil
		}
		if visited[cur.RootID] {
			return mk(KindChain, cur.RootID, "trailing-edge walk found a prev_root_id cycle"), nil
		}
		visited[cur.RootID] = true
		if child != nil {
			want, got := child.Root.GetPrevRootHash(), cur.Root.GetRootHash()
			if len(want) == 0 || !bytes.Equal(want, got) {
				return mk(KindChain, child.RootID, fmt.Sprintf("chain link to trailing-edge predecessor %q broken (root_hash mismatch)", cur.RootID)), nil
			}
			if d := hashAlgMixDetail(child.Root, cur.Root); d != "" {
				return mk(KindChain, child.RootID, "trailing-edge predecessor "+cur.RootID+": "+d), nil
			}
			if d := tsOrderDetail(child.Root, cur.Root); d != "" {
				return mk(KindChain, child.RootID, "trailing-edge predecessor "+cur.RootID+": "+d), nil
			}
		}
		if d := rootSignatureDetail(*cur, cfg.NotaryPubKey); d != "" {
			return mk(KindRootSignature, cur.RootID, "trailing-edge root: "+d), nil
		}
		proof, err := cfg.Anchor.VerifyAnchorProof(ctx, *cur, cfg.AnchorPubKey)
		if err != nil {
			return nil, fmt.Errorf("scan: partition %d: verify-anchor-proof failed for trailing-edge root %q: %w", partition, cur.RootID, err)
		}
		if n, ok := wormLapsedNote(cfg, *cur, proof); ok {
			addNote(fmt.Sprintf("partition %d: trailing-edge %s", partition, n))
		} else if !proof.OK {
			return mk(KindAnchorProof, cur.RootID, "trailing-edge root: "+proof.Detail), nil
		}
		ts := cur.Root.GetNotaryTsTo()
		if ts == 0 {
			return mk(KindChain, cur.RootID, "trailing-edge root carries no notary_ts_to"), nil
		}
		if ts < cfg.ToTS {
			pred = cur
			break
		}
		child = cur
		prevID := cur.Root.GetPrevRootId()
		if prevID == "" {
			break // genesis: nothing precedes it
		}
		if last != nil && prevID == last.RootID {
			want, got := cur.Root.GetPrevRootHash(), last.Root.GetRootHash()
			if len(want) == 0 || !bytes.Equal(want, got) {
				return mk(KindChain, cur.RootID, fmt.Sprintf("chain link from trailing-edge root to last enumerated root %q broken (root_hash mismatch)", last.RootID)), nil
			}
			if d := hashAlgMixDetail(cur.Root, last.Root); d != "" {
				return mk(KindChain, cur.RootID, "last enumerated root "+last.RootID+": "+d), nil
			}
			if d := tsOrderDetail(cur.Root, last.Root); d != "" {
				return mk(KindChain, cur.RootID, "last enumerated root "+last.RootID+": "+d), nil
			}
			pred = last
			break
		}
		next, err := cfg.Anchor.FetchRoot(ctx, partition, prevID)
		if errors.Is(err, ErrAmbiguousRoot) {
			return mk(KindChain, cur.RootID, fmt.Sprintf("trailing-edge predecessor %q is ambiguous in the anchor: %v", prevID, err)), nil
		}
		if errors.Is(err, ErrMalformedRootKey) {
			return []Finding{malformedKeyFinding(partition, err)}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("scan: partition %d: fetch of trailing-edge predecessor %q failed: %w", partition, prevID, err)
		}
		if next == nil {
			return mk(KindChain, cur.RootID, fmt.Sprintf("trailing-edge predecessor %q does not exist in the anchor -- root(s) deleted", prevID)), nil
		}
		cur = next
	}
	if child == nil {
		if !fromHead {
			return mk(KindChain, start.RootID, "trailing-edge walk ended without a root at or after the window's end"), nil
		}
		return nil, nil // the head's signed timestamp disagrees with the pointer; the head cross-check reports it
	}

	if last != nil {
		if pred == nil || pred.RootID != last.RootID {
			prevID := child.Root.GetPrevRootId()
			return mk(kind, last.RootID, fmt.Sprintf("the first root at or after the window's end (%q) chains to %q, not to the last enumerated root %q -- root(s) at the end of the window were withheld", child.RootID, prevID, last.RootID)), nil
		}
		return nil, nil
	}
	if pred != nil {
		if pts := pred.Root.GetNotaryTsTo(); pts >= cfg.FromTS {
			return mk(kind, pred.RootID, fmt.Sprintf("partition %d enumerated zero roots, but root %q (notary_ts_to=%d) is anchored inside the window [%d,%d) and chains to the first root after it -- window roots were withheld", partition, pred.RootID, pts, cfg.FromTS, cfg.ToTS)), nil
		}
	}
	return nil, nil
}
