//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

// This file implements steps 2 to 4: the per-root checks (signature, key id,
// chain link, anchor proof, offset ordering) and the details they report.
// See doc.go for the map of steps to files.

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// noCoverageSeq is the from_seq and to_seq of the heartbeat a partition signs
// before it has sealed any batch: the offset -1 carried as an unsigned value
// (2^64-1). It mirrors pkg/audit/verify's constant of the same name.
//
// Spec: audit-integrity-spec, "Heartbeat roots".
const noCoverageSeq = ^uint64(0)

// noCoverageOffset is noCoverageSeq as the scan's int64 offset: -1.
const noCoverageOffset int64 = -1

// isNeverSealedHeartbeat reports whether r is a partition's genesis heartbeat.
func isNeverSealedHeartbeat(r *notaryv1.SignedRoot) bool {
	return r.GetTreeSize() == 0 && r.GetFromSeq() == noCoverageSeq && r.GetToSeq() == noCoverageSeq
}

// coveredRange is a root's signed covered offset range. Offsets are int64
// elsewhere in the scan (they come from the notary's int64 JSON rows). A
// never-sealed heartbeat maps to {-1, -1}, the offset it stands for. Any other
// signed value beyond int64 cannot be a real offset and reports ok=false; a
// caller must then fail closed rather than skip its check.
func coveredRange(r *notaryv1.SignedRoot) (fromSeq, toSeq int64, ok bool) {
	if isNeverSealedHeartbeat(r) {
		return noCoverageOffset, noCoverageOffset, true
	}
	if r.GetFromSeq() > math.MaxInt64 || r.GetToSeq() > math.MaxInt64 {
		return 0, 0, false
	}
	return int64(r.GetFromSeq()), int64(r.GetToSeq()), true // #nosec G115 -- bounded above
}

func isHeartbeat(r *notaryv1.SignedRoot) bool { return r.GetTreeSize() == 0 }

// wormLapsedNote reports whether a failed anchor proof is only an expired
// S3 WORM lock whose root has also passed its retention floor under the
// trusted clock. That is the expected end of provider protection for a
// healthy deployment (retain-until is set to the retention floor), so it is
// an informational note rather than a finding. A root still inside its
// retention floor (or whose policy is unusable, or retain-all) stays a
// finding.
//
// Spec: audit-integrity-spec, "Completeness scan", step 3 (expired lock downgrade).
func wormLapsedNote(cfg Config, root EnumeratedRoot, proof AnchorProofResult) (string, bool) {
	if proof.OK || !proof.WORMExpired {
		return "", false
	}
	within := auditcore.RootFloorOK(root.Root, cfg.TrustedNowMs)
	if within == nil || *within {
		return "", false
	}
	return fmt.Sprintf("root %q: WORM expired; provider-unprotected (object-lock retain-until and retention floor have passed)", root.RootID), true
}

// keyTSMismatchDetail compares the timestamp in a listed S3 object key with
// the root's signed notary_ts_to. The key is unsigned, so a root planted under
// a different key disagrees with its own signature.
func keyTSMismatchDetail(r EnumeratedRoot) string {
	if !r.HasKeyTS {
		return ""
	}
	if ts := r.Root.GetNotaryTsTo(); ts != r.KeyTS {
		return fmt.Sprintf("object key timestamp %d differs from signed notary_ts_to=%d", r.KeyTS, ts)
	}
	return ""
}

// listingMismatchDetail returns a non-empty description when the root's signed
// partition or notary_ts_to disagrees with the partition and [fromTS, toTS)
// window it was enumerated under. An absent (zero) field is a mismatch.
func listingMismatchDetail(r *notaryv1.SignedRoot, partition int, fromTS, toTS int64) string {
	var parts []string
	if int64(r.GetPartition()) != int64(partition) {
		parts = append(parts, fmt.Sprintf("signed partition=%d differs from the partition %d it was listed under", r.GetPartition(), partition))
	}
	if ts := r.GetNotaryTsTo(); ts < fromTS || ts >= toTS {
		parts = append(parts, fmt.Sprintf("signed notary_ts_to=%d lies outside the window [%d,%d) it was listed under", ts, fromTS, toTS))
	}
	return strings.Join(parts, "; ")
}

// checkRoot runs the per-root checks (steps 2-4) for root against prev, its
// predecessor in the stream (nil for the first root).
//
// Spec: audit-integrity-spec, "Completeness scan", steps 2 and 3 (root signature, chain link, anchor proof).
func checkRoot(ctx context.Context, cfg Config, partition int, ps *partitionScan, root EnumeratedRoot, prev *EnumeratedRoot) error {
	sigFindingsBefore := ps.nfindings
	// Step 2a: root signature, read straight from the anchored envelope
	// (the anchor stores the signed envelope verbatim), so no call to the
	// audited system is needed.
	sigOK := true
	if d := rootSignatureDetail(root, cfg.NotaryPubKey); d != "" {
		sigOK = false
		ps.add(Finding{
			Kind: KindRootSignature, Partition: partition, RootID: root.RootID, Detail: d,
		})
	}
	if sigOK {
		// The signed id and digest sizes are only meaningful once the signature
		// holds.
		if d := rootBindingDetail(root); d != "" {
			ps.add(Finding{Kind: KindListingMismatch, Partition: partition, RootID: root.RootID, Detail: d})
		}
	}

	// Listing cross-check: the partition and window a root was listed under
	// come from unsigned data (S3 object keys, the untrusted immudb
	// discovery index). Compare them with the root's own signed values so a
	// root cannot be presented under the wrong partition or window. This
	// runs before the partition_count gate below, so a misplaced root never
	// attests the count (the finding it raises also blocks it).
	d := listingMismatchDetail(root.Root, partition, cfg.FromTS, cfg.ToTS)
	if kd := keyTSMismatchDetail(root); kd != "" {
		if d != "" {
			d += "; "
		}
		d += kd
	}
	if d != "" {
		ps.add(Finding{
			Kind: KindListingMismatch, Partition: partition, RootID: root.RootID, Detail: d,
		})
	}

	// partition_count is attested only by a root whose signature verified:
	// an edited count fails its signature and must not steer coverage (or
	// the all-partitions resolution) toward a number nobody signed.
	if ps.nfindings == sigFindingsBefore {
		if pc := int64(root.Root.GetPartitionCount()); pc > ps.maxPartCount {
			ps.maxPartCount = pc
		}
		if ps.hashAlg == notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
			ps.hashAlg = root.Root.GetHashAlg()
		}
	}

	// Step 2b: chain link to predecessor (within this enumerated window).
	// The first enumerated root's prev_root_id may point outside the window;
	// that predecessor is checked up front by checkLeadingEdge, on both anchor
	// tiers. (The immudb enumeration stops at the window floor without
	// verifying it, and walking further back is the job of an earlier window.)
	if prev != nil {
		if curPrevID := root.Root.GetPrevRootId(); curPrevID != prev.RootID || len(root.Root.GetPrevRootHash()) == 0 || !bytes.Equal(root.Root.GetPrevRootHash(), prev.Root.GetRootHash()) {
			detail := fmt.Sprintf("chain link to predecessor %q broken", prev.RootID)
			if curPrevID != "" && curPrevID == prev.Root.GetPrevRootId() {
				// Both roots name the same predecessor: a fork, signed by the key holder.
				detail = fmt.Sprintf("fork: this root and the preceding root %q both name %q as their predecessor", prev.RootID, curPrevID)
			}
			ps.add(Finding{Kind: KindChain, Partition: partition, RootID: root.RootID, Detail: detail})
		}
		if d := hashAlgMixDetail(root.Root, prev.Root); d != "" {
			ps.add(Finding{Kind: KindChain, Partition: partition, RootID: root.RootID, Detail: d})
		}
		if d := tsOrderDetail(root.Root, prev.Root); d != "" {
			ps.add(Finding{Kind: KindChain, Partition: partition, RootID: root.RootID, Detail: d})
		}
	}

	// Step 3: the root's own anchor proof (spec "immudb anchor" or "S3 / WORM
	// anchor"). It is recomputed from a live fetch of the anchor, so for S3 it
	// goes further than the offline verifier, which can only check the bundle's
	// own content_digest binding.
	proof, err := cfg.Anchor.VerifyAnchorProof(ctx, root, cfg.AnchorPubKey)
	if err != nil {
		return fmt.Errorf("scan: partition %d: verify-anchor-proof failed for root %q: %w", partition, root.RootID, err)
	}
	if n, ok := wormLapsedNote(cfg, root, proof); ok {
		ps.addNote(fmt.Sprintf("partition %d: %s", partition, n))
	} else if !proof.OK {
		ps.add(Finding{
			Kind: KindAnchorProof, Partition: partition, RootID: root.RootID,
			Detail: proof.Detail,
		})
	}

	checkOffsetOrdering(partition, ps, root, prev)

	cfg.Progress.rootChecked(partition, root.Root.GetNotaryTsTo())
	return nil
}

// checkOffsetOrdering is step 4: offset ordering, with the heartbeat
// degenerate-range exception. Offsets with no leaf (transaction
// markers, refused or already-sealed records) are expected on a healthy
// deployment, inside a root and at a root boundary alike, so a FORWARD jump
// between roots is informational (counted, never a finding): the root commits
// to the leaves it covers and the prev_root_hash chain (step 2b) commits to
// the set of roots, neither depending on offset density. Only an overlap or
// regression -- a root that starts at or before its predecessor's last
// offset -- is a finding.
//
// Spec: audit-integrity-spec, "Completeness scan", step 4 (offset ordering).
func checkOffsetOrdering(partition int, ps *partitionScan, root EnumeratedRoot, prev *EnumeratedRoot) {
	curFrom, curTo, curOK := coveredRange(root.Root)
	if curOK && !isHeartbeat(root.Root) {
		// Interior non-leaf offsets: range span beyond tree_size.
		if ts := root.Root.GetTreeSize(); ts <= math.MaxInt64 {
			if gap := (curTo - curFrom + 1) - int64(ts); gap > 0 { // #nosec G115 -- bounded above
				ps.nonLeafOffsets += gap
			}
		}
	}
	if !curOK {
		// Fail closed: a signed range this scan cannot represent cannot be
		// ordered, and skipping the check would hide a bad root.
		ps.add(Finding{
			Kind: KindContiguity, Partition: partition, RootID: root.RootID,
			Detail: fmt.Sprintf("covered_range {%d,%d} is not a representable offset range, so its ordering cannot be checked", root.Root.GetFromSeq(), root.Root.GetToSeq()),
		})
		return
	}
	if prev == nil {
		return
	}
	_, prevTo, prevOK := coveredRange(prev.Root)
	if !prevOK {
		return // already reported when prev was the current root
	}
	switch {
	case isHeartbeat(root.Root):
		if curFrom != prevTo || curTo != prevTo {
			ps.add(Finding{
				Kind: KindContiguity, Partition: partition, RootID: root.RootID,
				Detail: fmt.Sprintf("heartbeat root's covered_range {%d,%d} does not degenerately re-assert predecessor's to_seq %d", curFrom, curTo, prevTo),
			})
		}
	case isNeverSealedHeartbeat(prev.Root):
		// Nothing was sealed before this root, so no offset precedes it.
	case curFrom <= prevTo:
		ps.add(Finding{
			Kind: KindContiguity, Partition: partition, RootID: root.RootID,
			Detail: fmt.Sprintf("overlap: predecessor covered_range.to_seq=%d, this root's covered_range.from_seq=%d (a root must start after its predecessor's last offset)", prevTo, curFrom),
		})
	default:
		// Boundary non-leaf offsets (informational).
		ps.nonLeafOffsets += curFrom - prevTo - 1
	}
}
