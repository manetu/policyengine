//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

// This file implements step 5: the cross-check of the anchor head pointer
// against the signed root it names, and the tail check against it.
// See doc.go for the map of steps to files.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
)

const (
	// DefaultMaxHeadAge is the freshness bound applied when Config.MaxHeadAge
	// is zero. It matches the default --max-anchor-delay: the notary refreshes
	// heads periodically, so only a real outage (or a replayed pointer) is
	// older than a day.
	DefaultMaxHeadAge = 24 * time.Hour
	// NoHeadAgeLimit, as Config.MaxHeadAge, disables the freshness check.
	NoHeadAgeLimit time.Duration = -1
	// headClockSkewMs is the tolerance for the clock-sanity checks: head_ts
	// may lead the verifier's trusted clock, and trail the tip root's
	// notary_ts_to, by at most this much.
	headClockSkewMs = int64(5 * time.Minute / time.Millisecond)
)

// maxHeadAge resolves Config.MaxHeadAge: 0 selects the default, a negative
// value disables the check (returned as 0).
func (cfg Config) maxHeadAge() time.Duration {
	switch {
	case cfg.MaxHeadAge == 0:
		return DefaultMaxHeadAge
	case cfg.MaxHeadAge < 0:
		return 0
	}
	return cfg.MaxHeadAge
}

// headAuthDetail reports why head cannot be trusted as the notary's
// attestation ("" when it can): an envelope that does not verify under the
// pinned keys (unsigned, unpinned key_id, invalid signature, relabelled key_id,
// unsupported hash_alg or format_version, or a payload that is not a head), or an
// implausible head_ts. The two clock checks keep a head from being future-dated to
// outlive a freshness window, or back-dated against its own tip root.
//
// Spec: audit-integrity-spec, "Signed head", verification checks 1-2.
func headAuthDetail(cfg Config, head *AnchorPointer) string {
	ve, err := verify.VerifyEnvelope(cfg.NotaryPubKey, head.Envelope, verify.HeadPayloadType)
	if err != nil {
		return "the head envelope does not verify under a pinned notary key: " + describeEnvelopeError(err)
	}
	// The pointer's fields steer the tail check and the partition count, so
	// they must be the ones the signature covers, whichever AnchorClient
	// decoded them.
	if h := ve.Head; h.GetRootId() != head.RootID || !bytes.Equal(h.GetRootHash(), head.RootHash) ||
		h.GetHashAlg() != head.HashAlg || h.GetToSeq() != uint64(head.ToSeq) || // #nosec G115 -- ToSeq is >= 0, or -1 for a never-sealed tip, which round-trips to 2^64-1
		h.GetNotaryTsTo() != head.NotaryTsTo || h.GetHeadTs() != head.HeadTs {
		return "the decoded head differs from the payload the signature covers"
	}
	if head.HeadTs > cfg.TrustedNowMs+headClockSkewMs {
		return fmt.Sprintf("head_ts %d is more than 5 minutes after the verifier's trusted clock %d -- a future-dated head", head.HeadTs, cfg.TrustedNowMs)
	}
	if head.HeadTs < head.NotaryTsTo-headClockSkewMs {
		return fmt.Sprintf("head_ts %d is more than 5 minutes before the tip root's notary_ts_to %d -- a head cannot be signed before its root", head.HeadTs, head.NotaryTsTo)
	}
	return ""
}

// checkHeadFreshness is the freshness bound that makes a rolled-back head
// visible: an old head carries an old signed head_ts, and a fresh one needs
// the notary key. It returns a stale-head finding when the head's age exceeds
// the bound. The head is authentic, so the caller still
// uses it for the tail check. A disabled bound reports no finding.
//
// Spec: audit-integrity-spec, "Signed head", verification check 4.
func checkHeadFreshness(cfg Config, partition int, head *AnchorPointer) *Finding {
	ageMs := cfg.TrustedNowMs - head.HeadTs
	limit := cfg.maxHeadAge()
	if limit > 0 && ageMs > limit.Milliseconds() {
		return &Finding{
			Kind: KindStaleHead, Partition: partition, RootID: head.RootID,
			Detail: fmt.Sprintf("the head was signed %s before the trusted clock (head_ts=%d), beyond --max-head-age %s -- a rolled-back (replayed) head, a producer that stopped publishing heads, or a decommissioned deployment; the tail of the partition may be older than the head claims", time.Duration(ageMs)*time.Millisecond, head.HeadTs, limit),
		}
	}
	return nil
}

// checkTail is step 5: the tail check against the anchor's own head,
// verdict-bearing only when the head falls inside the scanned window.
// ToSeq alone can't distinguish "the head is a later root outside
// this window" (benign -- e.g. auditing a closed historical period while
// the partition has kept sealing since) from "roots were withheld from
// inside it" (tamper): both look identical as head.ToSeq >
// lastEnumerated.ToSeq. NotaryTsTo resolves the ambiguity: only when the
// head's own notary_ts_to is still within [FromTS, ToTS) is the tail check
// verdict-bearing.
//
// Even then the last enumerated root is deliberately NOT required to BE
// the head. The head pointer is written best-effort AFTER the root it
// names, so it routinely lags the newest root: a last root newer than the
// head is ordinary lag and is never reported (requiring id equality would
// flag every healthy deployment). Only a last root OLDER than the head --
// lower to_seq, or equal to_seq with an older notary_ts_to when the head
// is a heartbeat -- shows that roots were withheld.
//
// Spec: audit-integrity-spec, "Completeness scan", step 5 (tail against the head pointer).
func checkTail(cfg Config, partition int, ps *partitionScan, last *EnumeratedRoot, head *AnchorPointer) {
	if last == nil || head == nil {
		return
	}
	_, lastToSeq, ok := coveredRange(last.Root)
	switch {
	case head.NotaryTsTo >= cfg.ToTS:
		// The head is outside this window -- nothing about the tail is
		// verdict-bearing here. Not a finding: a scope note only.
		ps.headOutsideWindow = true
	case !ok:
		// Fail closed: the last root's range cannot be compared with the head,
		// and a verdict-bearing check must not be skipped for that.
		ps.add(Finding{
			Kind: KindTailTruncation, Partition: partition, RootID: last.RootID,
			Detail: fmt.Sprintf("last enumerated root's covered_range {%d,%d} is not a representable offset range, so the tail cannot be checked against anchor-head seq %d", last.Root.GetFromSeq(), last.Root.GetToSeq(), head.ToSeq),
		})
	case lastToSeq < head.ToSeq:
		ps.add(Finding{
			Kind: KindTailTruncation, Partition: partition, RootID: last.RootID,
			Detail: fmt.Sprintf("last enumerated root covers up to seq %d, but anchor-head reports seq %d -- roots were withheld", lastToSeq, head.ToSeq),
		})
	case lastToSeq == head.ToSeq && lastTsBehindHead(*last, head):
		// Tie on to_seq (e.g. the head is a heartbeat, covered_range
		// {t,t}): broken by notary_ts_to. A last root OLDER than the
		// head means tail root(s) were withheld. A last root NEWER
		// than the head is ordinary pointer lag: never reported.
		ps.add(Finding{
			Kind: KindTailTruncation, Partition: partition, RootID: last.RootID,
			Detail: fmt.Sprintf("last enumerated root ties anchor-head at seq %d but its notary_ts_to is older than the head's %d -- tail root(s) (e.g. a heartbeat) were withheld", head.ToSeq, head.NotaryTsTo),
		})
	}
}

// checkHeadAgainstSignedRoot cross-checks the head against the notary-signed
// root it names: the root must exist, carry a valid signature under the pinned
// key, and agree with the head's to_seq, notary_ts_to and root_hash. A
// head rolled back to an older genuine root is caught not here but by
// checkHeadFreshness: the old head carries an old head_ts.
//
// It deliberately does not rely on an immudb inclusion proof of the pointer
// entry itself: such a proof only shows that the server holds the value in a
// signed state, not that it is the latest pointer or that the notary wrote
// it. Fetching and verifying the root the pointer names ties the pointer to
// something the notary actually signed.
//
// Spec: audit-integrity-spec, "Completeness scan", step 5 (head pointer cross-check).
func checkHeadAgainstSignedRoot(ctx context.Context, cfg Config, partition int, head *AnchorPointer) ([]Finding, error) {
	mk := func(detail string) []Finding {
		return []Finding{{Kind: KindAnchorHead, Partition: partition, RootID: head.RootID, Detail: detail}}
	}
	root, err := cfg.Anchor.FetchRoot(ctx, partition, head.RootID)
	if errors.Is(err, ErrAmbiguousRoot) {
		return []Finding{{Kind: KindChain, Partition: partition, RootID: head.RootID,
			Detail: fmt.Sprintf("anchor-head root %q is ambiguous in the anchor: %v", head.RootID, err)}}, nil
	}
	if errors.Is(err, ErrMalformedRootKey) {
		return []Finding{malformedKeyFinding(partition, err)}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan: partition %d: fetch of anchor-head root %q failed: %w", partition, head.RootID, err)
	}
	if root == nil {
		return mk(fmt.Sprintf("anchor-head names root %q, which does not exist in the anchor", head.RootID)), nil
	}
	if d := rootSignatureDetail(*root, cfg.NotaryPubKey); d != "" {
		return mk("anchor-head root: " + d), nil
	}
	var out []Finding
	if p := root.Root.GetPartition(); int64(p) != int64(partition) {
		out = append(out, mk(fmt.Sprintf("anchor-head pointer for partition %d names root %q whose signed partition is %d", partition, head.RootID, p))...)
	}
	if _, toSeq, ok := coveredRange(root.Root); !ok || toSeq != head.ToSeq {
		out = append(out, mk(fmt.Sprintf("anchor-head pointer to_seq=%d disagrees with signed root %q (to_seq=%d)", head.ToSeq, head.RootID, root.Root.GetToSeq()))...)
	}
	if ts := root.Root.GetNotaryTsTo(); ts != head.NotaryTsTo {
		out = append(out, mk(fmt.Sprintf("anchor-head pointer notary_ts_to=%d disagrees with signed root %q (notary_ts_to=%d)", head.NotaryTsTo, head.RootID, ts))...)
	}
	if h := root.Root.GetRootHash(); !bytes.Equal(h, head.RootHash) {
		out = append(out, mk(fmt.Sprintf("anchor-head root_hash=%s disagrees with signed root %q (root_hash=%s)", auditcore.B64URLEncode(head.RootHash), head.RootID, auditcore.B64URLEncode(h)))...)
	}
	if a := root.Root.GetHashAlg(); a != head.HashAlg {
		out = append(out, mk(fmt.Sprintf("anchor-head hash_alg %s disagrees with signed root %q (hash_alg %s)", head.HashAlg, head.RootID, a))...)
	}
	return out, nil
}

// lastTsBehindHead reports whether the last enumerated root's notary_ts_to is
// strictly older than the anchor head's. A last root without a notary_ts_to
// never flags (the listing cross-check reports it).
func lastTsBehindHead(last EnumeratedRoot, head *AnchorPointer) bool {
	ts := last.Root.GetNotaryTsTo()
	return ts != 0 && ts < head.NotaryTsTo
}
