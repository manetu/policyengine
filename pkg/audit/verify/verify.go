//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// IntegrityStatus is the per-record outcome of [VerifyBundle].
type IntegrityStatus string

// Possible per-record outcomes. A record is proven by its leaf hash plus a
// Merkle inclusion under a signed root; there is no per-record signature, so a
// record either verifies or it does not.
const (
	StatusVerified IntegrityStatus = "verified"
	StatusTampered IntegrityStatus = "tampered"
	// StatusUnverifiable means the record could not be checked because the
	// signed root it sits under was signed by a key that is not pinned (see
	// [KeyIDMismatch]). It is not evidence of tampering: after a key rotation
	// the retired key's roots look exactly like this until that key is pinned.
	StatusUnverifiable IntegrityStatus = "unverifiable"
)

// ExitUnknownKey is [Result.ExitCode] when the only thing that stopped the
// bundle verifying is that a signed root names a key that is not pinned. Any
// other failure, including a bad signature under a pinned key, is exit 1, so 4
// is returned only when nothing else is wrong. It is the process exit code of
// `mpe audit bundle verify` as well.
const ExitUnknownKey = 4

// ChainStatus is the outcome of the root-chain check.
type ChainStatus string

// Possible root-chain outcomes. ChainCaveat is a non-fatal warning that the
// chain was not (fully) checked: a root names a predecessor that is not in the
// bundle or is signed by a key that is not pinned, so only an online walk or the
// missing key can confirm that link; or no link was checked at all, because the
// bundle holds no signed root or every root claims to be the first (it has no
// prev_root_id), so continuity with earlier roots is not shown. ChainOK means at
// least one link was checked and none failed.
const (
	ChainOK     ChainStatus = "ok"
	ChainFailed ChainStatus = "failed"
	ChainCaveat ChainStatus = "caveat"
)

// SetStatus is the overall bundle-verification outcome.
type SetStatus string

// Possible overall outcomes.
const (
	// SetComplete means every bundled record verified and nothing in the bundle
	// failed. It says nothing about records the bundle does not contain; see
	// "What a bundle cannot show" in the package documentation.
	SetComplete   SetStatus = "complete"
	SetIncomplete SetStatus = "incomplete"
)

// RecordResult is one bundled record's verification outcome.
type RecordResult struct {
	RecordID string
	Status   IntegrityStatus
	Detail   string
	// MerkleOK is nil when the inclusion proof was not checked (an earlier
	// check failed).
	MerkleOK *bool
	// RootID is the root the record claims to be sealed under.
	RootID string
	// LeafHash is the leaf hash recomputed from the record's record_pb.
	LeafHash  []byte
	Partition uint32
	Offset    int64
}

// UnpinnedRoot is a signed root whose envelope names a key_id that is not in the
// pinned keyring.
type UnpinnedRoot struct {
	RootID string
	// KeyID is the key_id the root's signature names, clipped for display.
	KeyID string
}

// KeyIDMismatch describes a bundle that could not be fully verified only
// because some signed roots name keys that are not pinned. It usually means a
// key rotation: pin the retired keys as well and verify again. It is also what a
// root signed by a key the auditor has never seen looks like, so it is a prompt
// to investigate, not a clean result. Roots and key ids come from the bundle and
// are untrusted display data: sanitise them before printing.
type KeyIDMismatch struct {
	// Roots lists every root that names an unpinned key, sorted by root id.
	Roots []UnpinnedRoot
	// NeededKeyIDs are the distinct key ids the bundle needs and the keyring
	// lacks, sorted.
	NeededKeyIDs []string
	// PinnedKeyIDs are the key ids that were pinned, sorted.
	PinnedKeyIDs []string
	// VerifiedRecords is how many bundled records verified.
	VerifiedRecords int
	// ExpectedRecordVerified is set only when Options.ExpectedRecordID was
	// given, and says whether a verified record embeds that id. When it is true
	// the requested record itself is proven and only a root it chains to is not.
	ExpectedRecordVerified *bool
}

// DuplicatePosition is one place a duplicated record id appears.
type DuplicatePosition struct {
	RootID    string
	Partition uint32
	Offset    int64
	LeafHash  []byte
}

// DuplicateID describes a record id that occurs at more than one position. When
// Identical, every occurrence has the same leaf hash: an at-least-once producer
// retry, benign and informational. Otherwise it is an anomaly (a relabelling or
// substitution looks like this) and the counter-example is Positions, which
// carries each conflicting leaf.
type DuplicateID struct {
	RecordID  string
	Identical bool
	Positions []DuplicatePosition
}

// RequireAnchor selects which optional anchor types must be present and keyed,
// turning an absent or unkeyed anchor into a hard failure instead of a skip.
type RequireAnchor struct {
	Immudb bool
	S3     bool
}

// Options carries the out-of-band trust roots and policy flags for
// [VerifyBundle].
type Options struct {
	// ImmudbPublicKey is the immudb server's signing key (out-of-band), or nil
	// to skip immudb anchor validation. It must be a bare key from
	// [ParsePublicKey], not a Keyring.
	ImmudbPublicKey interface{}
	// RequireAnchor makes a root's anchor mandatory: a missing or unverifiable
	// one fails instead of being skipped. ExpectedImmudbDatabase and
	// ExpectedS3Bucket each imply their backend's requirement.
	RequireAnchor RequireAnchor
	// RequireChain elevates a root-chain caveat (a root whose prev_root_id names
	// a predecessor that is not in the bundle) to a failure when the bundled
	// roots of a partition are not one contiguous chain: a hole between two
	// bundled roots, or a root that no bundled root links to. A bundle that
	// merely starts partway through the history (one root with an absent
	// predecessor, linked to by a bundled root) stays a caveat. See chainGap.
	RequireChain bool
	// ExpectedRecordID is the record id the auditor asked about. The bundle must
	// contain a verified record whose record_pb embeds this id.
	ExpectedRecordID string
	// ExpectedImmudbDatabase pins the immudb database the anchor must be for.
	// It requires ImmudbPublicKey (otherwise the anchor is never checked and
	// the pin never compared; VerifyBundle returns an error) and implies
	// RequireAnchor.Immudb, so a bundle with the anchor stripped fails.
	ExpectedImmudbDatabase string
	// ExpectedS3Bucket pins the S3 bucket an anchor must name. The signed root
	// does not name a bucket, so unless it is set the anchor's bucket is
	// whatever the bundle says. It implies RequireAnchor.S3, so a bundle with
	// the anchor stripped fails.
	ExpectedS3Bucket string
	// AcceptS3ConsistencyOnly lets a REQUIRED s3 anchor pass on consistency
	// alone. The offline s3 check compares the anchor's content_digest with the
	// digest of the bundle's own signed root and never contacts S3, so it can
	// never show that the object exists: whoever builds a bundle can attach a
	// consistent anchor to an object that was never written. Unless this is set,
	// a required s3 anchor (RequireAnchor.S3, or ExpectedS3Bucket, which implies
	// it) that is merely consistent fails. It does not rescue an anchor that is
	// absent or does not bind, and it has no effect on an anchor that is not
	// required.
	AcceptS3ConsistencyOnly bool
	// MaxAnchorDelay bounds how long after a root was sealed its immudb anchor
	// may have been written. Zero selects [DefaultMaxAnchorDelay];
	// [NoAnchorDelayLimit] disables the check. It applies only when
	// ImmudbPublicKey is set.
	MaxAnchorDelay time.Duration
}

// AnchorCounts tallies per-root anchor outcomes.
type AnchorCounts struct {
	Verified, Failed, Skipped, Total int
	// Consistent counts roots whose anchor is self-consistent only (s3).
	Consistent int
}

// AnchorSetState is the aggregate of an [AnchorCounts].
type AnchorSetState string

// Possible aggregate anchor states across the roots of a bundle.
const (
	AnchorSetVerified AnchorSetState = "verified"
	// AnchorSetConsistent: every root's anchor is self-consistent with the
	// bundle (s3); existence is not shown.
	AnchorSetConsistent AnchorSetState = "consistent"
	AnchorSetFailed     AnchorSetState = "failed"
	AnchorSetSkipped    AnchorSetState = "skipped"
	AnchorSetPartial    AnchorSetState = "partial"
)

// State is FAILED if any root failed; VERIFIED if every root verified;
// CONSISTENT if every root is consistent; PARTIAL if some verified or are
// consistent and the rest were skipped; otherwise SKIPPED.
func (c AnchorCounts) State() AnchorSetState {
	switch {
	case c.Failed > 0:
		return AnchorSetFailed
	case c.Total > 0 && c.Verified == c.Total:
		return AnchorSetVerified
	case c.Total > 0 && c.Consistent == c.Total:
		return AnchorSetConsistent
	case c.Verified > 0 || c.Consistent > 0:
		return AnchorSetPartial
	default:
		return AnchorSetSkipped
	}
}

// Detail renders the counts, e.g. "0 verified, 0 failed, 3 skipped across 3 root(s)".
func (c AnchorCounts) Detail() string {
	if c.Consistent > 0 {
		return fmt.Sprintf("%d verified, %d consistent, %d failed, %d skipped across %d root(s)", c.Verified, c.Consistent, c.Failed, c.Skipped, c.Total)
	}
	return fmt.Sprintf("%d verified, %d failed, %d skipped across %d root(s)", c.Verified, c.Failed, c.Skipped, c.Total)
}

// Result is the outcome of [VerifyBundle].
type Result struct {
	// ExitCode is the process exit code of `mpe` bundle verification: 0 =
	// complete and verified, 1 = tampered or failed, [ExitUnknownKey] (4) = not
	// verified only because a signed root names an unpinned key. Informational
	// findings (identical duplicate ids) never change it.
	ExitCode int
	Records  []RecordResult
	// DistinctRecords is the number of distinct non-empty record ids in
	// Records, verified or not: a record id that occurs at several positions
	// counts once.
	DistinctRecords int
	// RootSigOK is true when the bundle has at least one root and every root's
	// envelope verified (rules 1 to 5), its root_id was recomputed correctly, and
	// its digests have the length its hash_alg requires.
	RootSigOK bool
	// RootSigMissing is true when the bundle carries no signed roots at all.
	RootSigMissing bool
	// RootFailures describes every root whose envelope was rejected, keyed by
	// root_id, with the failure kind.
	RootFailures map[string]*EnvelopeError
	// RootIDMismatches describes every root whose id is not the one recomputed
	// from its signed fields, or that cannot be recomputed.
	RootIDMismatches []string
	// HashAlgProblem is non-empty when hash_alg is mixed within the bundle
	// (rule 6).
	HashAlgProblem string
	ChainStatus    ChainStatus
	ChainDetail    string
	// FloorOK is the retention floor of the oldest root, under that root's own
	// policy: true while its records must still exist at the trusted time, false
	// once the floor has passed (an absence would then be authorized). false is
	// informational and does not change ExitCode. FloorOK is nil when any root's
	// retention policy could not be evaluated; callers must treat nil as a
	// failure.
	FloorOK *bool
	// KeyMismatch is set exactly when ExitCode is [ExitUnknownKey].
	KeyMismatch *KeyIDMismatch
	// SetStatus and ExitCode are two views of one verdict: SetComplete if and
	// only if ExitCode is 0.
	SetStatus SetStatus
	// AnchorCmds maps "immudb <root_id>" and "s3 <root_id>" to a line an auditor
	// can use to look the anchor up independently: for immudb, a reference
	// (database and tx_id, with the proof's hash and length in a comment); for S3,
	// an aws s3api head-object command. It is informational and never verified.
	AnchorCmds map[string]string
	// ImmudbResult / S3Result are the aggregate anchor summaries: set for a
	// failure or when every root verified (consistent for s3); ImmudbCounts and
	// S3Counts are the authoritative per-root view.
	ImmudbResult *ImmudbResult
	S3Result     *S3Result
	ImmudbCounts *AnchorCounts
	S3Counts     *AnchorCounts
	// ExpectedRecordMissing is true when Options.ExpectedRecordID was set and no
	// verified record embeds that id.
	ExpectedRecordMissing bool
	// Roots maps root_id to every root whose envelope verified.
	Roots map[string]*VerifiedEnvelope

	// Duplicates lists record ids found at more than one position, identical
	// (informational) and conflicting (anomaly) alike, sorted by id.
	Duplicates []DuplicateID
	// DuplicateRequested lists ids repeated in requested_ids. This is a
	// different finding from Duplicates: it is about the unsigned request, not
	// the evidence, and it fails the bundle.
	DuplicateRequested []string
	// RequestedPresent is true when the bundle declares requested_ids;
	// RequestedCount is the number of distinct ids declared. MissingRequested
	// are declared ids absent from the records; Unrequested are bundled ids
	// not declared. Either being non-empty fails the bundle.
	RequestedPresent bool
	RequestedCount   int
	MissingRequested []string
	Unrequested      []string
}

// Conflicts returns the duplicate ids whose leaf hashes differ (anomalies).
func (r Result) Conflicts() []DuplicateID {
	var out []DuplicateID
	for _, d := range r.Duplicates {
		if !d.Identical {
			out = append(out, d)
		}
	}
	return out
}

// Informational returns the duplicate ids whose occurrences are identical
// (benign, at-least-once producer retries).
func (r Result) Informational() []DuplicateID {
	var out []DuplicateID
	for _, d := range r.Duplicates {
		if d.Identical {
			out = append(out, d)
		}
	}
	return out
}

func tamper(detail string) (IntegrityStatus, string) { return StatusTampered, detail }

// isUnpinnedKey reports whether ef is a root signed under a key_id the auditor
// could pin: the signature named one and no pinned key matches. A signature with
// no key_id at all is malformed, not a rotation, and stays a failure.
func isUnpinnedKey(ef *EnvelopeError) bool {
	return ef != nil && ef.Kind == FailUnpinnedKeyID && ef.KeyID != ""
}

// verifyRecord checks one bundled record against the verified roots (everything
// except the cross-record duplicate rule).
func verifyRecord(rec *notaryv1.BundledRecord, roots map[string]*VerifiedEnvelope, rootFailures map[string]*EnvelopeError) RecordResult {
	rr := RecordResult{RecordID: rec.GetRecordId(), RootID: rec.GetRootId(), Offset: rec.GetProof().GetOffset(), Partition: rec.GetProof().GetPartition()}
	fail := func(detail string) RecordResult {
		rr.Status, rr.Detail = tamper(detail)
		return rr
	}
	if rec.GetRecordId() == "" {
		return fail("record_id binding failed: bundled record carries no record_id")
	}
	alg := rec.GetHashAlg()
	if !auditcore.SupportedHashAlg(alg) {
		return fail(fmt.Sprintf("record hash_alg %s is unspecified or unsupported", alg))
	}
	if len(rec.GetRecordPb()) == 0 {
		return fail("record cannot be verified: record_pb is missing")
	}
	computed, err := auditcore.Digest(alg, rec.GetRecordPb())
	if err != nil {
		return fail(err.Error())
	}
	rr.LeafHash = computed
	if !bytes.Equal(computed, rec.GetLeafHash()) {
		return fail("leaf hash mismatch: record_pb has been modified")
	}
	embedded, err := accessRecordMetadataID(rec.GetRecordPb())
	if err != nil {
		return fail("record_id binding failed: record_pb does not decode as an AccessRecord")
	}
	if embedded == "" || embedded != rec.GetRecordId() {
		return fail(fmt.Sprintf("record_id mismatch: bundle claims %q but record_pb's embedded metadata.id is %q",
			escapeControl(clip(rec.GetRecordId())), escapeControl(clip(embedded))))
	}
	root, ok := roots[rec.GetRootId()]
	if !ok {
		if ef, failed := rootFailures[rec.GetRootId()]; failed {
			if isUnpinnedKey(ef) {
				rr.Status = StatusUnverifiable
				rr.Detail = "cannot verify: the record's signed root was signed by a key that is not in the pinned keyring (key-id mismatch, possible key rotation)"
				return rr
			}
			return fail("the record's signed root was rejected: " + ef.Error())
		}
		return fail(fmt.Sprintf("the record's root %q is not among the bundle's signed roots", clip(rec.GetRootId())))
	}
	if root.Root.GetHashAlg() != alg {
		return fail(fmt.Sprintf("record hash_alg %s differs from its signed root's %s", alg, root.Root.GetHashAlg()))
	}
	if why := checkMerkleInclusion(root.Root, rec); why != "" {
		f := false
		rr.MerkleOK = &f
		return fail("merkle inclusion failed: " + why)
	}
	t := true
	rr.MerkleOK = &t
	rr.Status, rr.Detail = StatusVerified, "leaf hash and merkle inclusion under the signed root verified"
	return rr
}

// classifyDuplicates applies verifier rule 7 over the bundled records, marking
// every occurrence of a conflicting id as tampered. It returns the duplicate
// groups sorted by id.
func classifyDuplicates(results []RecordResult) []DuplicateID {
	byID := make(map[string][]int)
	for i, r := range results {
		if r.RecordID == "" || r.LeafHash == nil || r.Status != StatusVerified {
			// A record that already failed keeps its own failure; it takes no
			// part in the duplicate rule, so it cannot be reported as an
			// informational duplicate or have its detail replaced.
			continue
		}
		byID[r.RecordID] = append(byID[r.RecordID], i)
	}
	var out []DuplicateID
	for id, idxs := range byID {
		if len(idxs) < 2 {
			continue
		}
		d := DuplicateID{RecordID: id, Identical: true}
		first := results[idxs[0]].LeafHash
		for _, i := range idxs {
			r := results[i]
			if !bytes.Equal(r.LeafHash, first) {
				d.Identical = false
			}
			d.Positions = append(d.Positions, DuplicatePosition{RootID: r.RootID, Partition: r.Partition, Offset: r.Offset, LeafHash: r.LeafHash})
		}
		sort.SliceStable(d.Positions, func(a, b int) bool {
			pa, pb := d.Positions[a], d.Positions[b]
			if pa.Partition != pb.Partition {
				return pa.Partition < pb.Partition
			}
			return pa.Offset < pb.Offset
		})
		if !d.Identical {
			// Built once per id: a hostile bundle may repeat one id many times.
			detail := fmt.Sprintf("record id %q appears with %d different leaf hashes (relabelling or substitution): %s",
				escapeControl(clip(id)), distinctHashes(d.Positions), describePositions(d.Positions))
			for _, i := range idxs {
				results[i].Status = StatusTampered
				results[i].Detail = detail
			}
		}
		out = append(out, d)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].RecordID < out[b].RecordID })
	return out
}

// flagPositionForks applies the rule that a (partition, offset) is sealed into
// exactly one root. Two different roots that both cover the same position are a
// fork, never a benign duplicate: a record resubmitted by a producer lands at a
// NEW offset. Every still-verified record whose position appears under more than
// one root id is marked tampered, even when the leaf hash is identical, because
// the signed roots disagree about what that position holds. Records that already
// failed keep their own failure. It runs after classifyDuplicates, whose
// verdicts it leaves alone.
func flagPositionForks(results []RecordResult) {
	type position struct {
		partition uint32
		offset    int64
	}
	rootsAt := map[position]map[string]bool{}
	for _, r := range results {
		at := position{r.Partition, r.Offset}
		if rootsAt[at] == nil {
			rootsAt[at] = map[string]bool{}
		}
		rootsAt[at][r.RootID] = true
	}
	for i := range results {
		r := &results[i]
		if r.Status != StatusVerified {
			continue
		}
		roots := rootsAt[position{r.Partition, r.Offset}]
		if len(roots) < 2 {
			continue
		}
		ids := make([]string, 0, len(roots))
		for id := range roots {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		shown := make([]string, 0, maxDescribedPositions)
		for j, id := range ids {
			if j == maxDescribedPositions {
				shown = append(shown, fmt.Sprintf("and %d more", len(ids)-j))
				break
			}
			shown = append(shown, escapeControl(clip(id)))
		}
		r.Status = StatusTampered
		r.Detail = fmt.Sprintf("(partition %d, offset %d) is sealed into %d different roots (a forked chain): %s",
			r.Partition, r.Offset, len(roots), strings.Join(shown, ", "))
	}
}

func distinctHashes(ps []DuplicatePosition) int {
	seen := map[string]bool{}
	for _, p := range ps {
		seen[string(p.LeafHash)] = true
	}
	return len(seen)
}

// maxDescribedPositions bounds how many positions a detail string lists; the
// full set stays in DuplicateID.Positions.
const maxDescribedPositions = 8

func describePositions(ps []DuplicatePosition) string {
	var sb strings.Builder
	for i, p := range ps {
		if i == maxDescribedPositions {
			fmt.Fprintf(&sb, "; and %d more", len(ps)-i)
			break
		}
		if i > 0 {
			sb.WriteString("; ")
		}
		fmt.Fprintf(&sb, "(partition %d, offset %d) leaf_hash %s", p.Partition, p.Offset, hex.EncodeToString(p.LeafHash))
	}
	return sb.String()
}

func orderedRoots(roots map[string]*VerifiedEnvelope) []string {
	ids := make([]string, 0, len(roots))
	for id := range roots {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sort.SliceStable(ids, func(i, j int) bool { return roots[ids[i]].Root.GetFromSeq() < roots[ids[j]].Root.GetFromSeq() })
	return ids
}

// partitionForkProblems reports the whole-partition rules that the per-link check
// in verifyChain cannot see, because they hold between roots that need not name
// each other. Per partition, over the roots that verified:
//
//   - the covered ranges [from_seq, to_seq] of the roots that sealed records
//     (tree_size > 0) must not overlap: an offset belongs to exactly one root;
//   - at most one root may have an empty prev_root_id (the genesis), and it must
//     be the earliest root of the partition by notary_ts_to.
//
// Two roots naming the same predecessor are the third fork rule; verifyChain
// checks that one as it walks the links. Every root named here was signed by a
// pinned key, so each problem is evidence that the signer issued conflicting
// roots, not a verifier limitation. The result is deterministic and bounded:
// ids are clipped and the whole list is cut at maxForkProblems.
func partitionForkProblems(roots map[string]*VerifiedEnvelope) []string {
	byPartition := map[uint32][]string{}
	for id, v := range roots {
		p := v.Root.GetPartition()
		byPartition[p] = append(byPartition[p], id)
	}
	partitions := make([]uint32, 0, len(byPartition))
	for p := range byPartition {
		partitions = append(partitions, p)
	}
	sort.Slice(partitions, func(i, j int) bool { return partitions[i] < partitions[j] })

	disp := func(id string) string { return escapeControl(clip(id)) }
	var problems []string
	for _, p := range partitions {
		ids := byPartition[p]
		// Earliest first; the id breaks a tie so the report does not depend on map order.
		sort.Slice(ids, func(i, j int) bool {
			a, b := roots[ids[i]].Root, roots[ids[j]].Root
			if a.GetNotaryTsTo() != b.GetNotaryTsTo() {
				return a.GetNotaryTsTo() < b.GetNotaryTsTo()
			}
			return ids[i] < ids[j]
		})

		// Overlap: walk the sealing roots by from_seq, remembering the one that reaches furthest.
		var sealing []string
		for _, id := range ids {
			if roots[id].Root.GetTreeSize() > 0 {
				sealing = append(sealing, id)
			}
		}
		sort.Slice(sealing, func(i, j int) bool {
			a, b := roots[sealing[i]].Root, roots[sealing[j]].Root
			if a.GetFromSeq() != b.GetFromSeq() {
				return a.GetFromSeq() < b.GetFromSeq()
			}
			return sealing[i] < sealing[j]
		})
		var maxID string
		var maxTo uint64
		for _, id := range sealing {
			r := roots[id].Root
			if maxID != "" && r.GetFromSeq() <= maxTo {
				problems = append(problems, fmt.Sprintf("partition %d: root %s [%d, %d] overlaps root %s ending at %d (forked chain)",
					p, disp(id), r.GetFromSeq(), r.GetToSeq(), disp(maxID), maxTo))
			}
			if maxID == "" || r.GetToSeq() > maxTo {
				maxID, maxTo = id, r.GetToSeq()
			}
		}

		// Genesis: only the first root of a partition may start a chain.
		var genesis []string
		for _, id := range ids {
			if roots[id].Root.GetPrevRootId() == "" {
				genesis = append(genesis, id)
			}
		}
		switch {
		case len(genesis) > 1:
			shown := make([]string, 0, maxDescribedPositions)
			for i, id := range genesis {
				if i == maxDescribedPositions {
					shown = append(shown, fmt.Sprintf("and %d more", len(genesis)-i))
					break
				}
				shown = append(shown, disp(id))
			}
			problems = append(problems, fmt.Sprintf("partition %d: %d roots have no predecessor (%s); only the first may start a chain",
				p, len(genesis), strings.Join(shown, ", ")))
		case len(genesis) == 1 && genesis[0] != ids[0]:
			problems = append(problems, fmt.Sprintf("partition %d: root %s has no predecessor but is not the earliest root of its partition (a second genesis)",
				p, disp(genesis[0])))
		}
		if len(problems) >= maxForkProblems {
			return problems[:maxForkProblems]
		}
	}
	return problems
}

// maxForkProblems bounds how many whole-partition fork findings a detail string
// carries; a hostile bundle can hold many conflicting roots.
const maxForkProblems = 8

// chainGap is what --require-chain adds to a chain caveat: why the bundled roots
// of a partition are not one contiguous chain, or "" when they are. A bundle is a
// window onto a longer history, so the chain may be open at its old end: the one
// root of a partition whose predecessor is absent is accepted when a bundled root
// links to it (that is what the service's own bundles look like for a record that
// is not in the first root). Not accepted:
//
//   - a second root with no predecessor in the bundle: a hole lies between two
//     bundled roots (a genesis root counts, so "genesis plus a root whose
//     predecessor is absent" is a hole too);
//   - a lone root that no bundled root links to: nothing ties it to the rest.
//
// A root whose predecessor is signed by an unpinned key is not counted (that link
// cannot be read, and the exit 4 outcome reports it), and the lone-root test is
// not applied at all while any root is unpinned. Partitions are judged in order
// and the first problem is returned, so the result does not depend on map order.
func chainGap(roots map[string]*VerifiedEnvelope, unpinned map[string]bool) string {
	named := map[string]bool{} // ids that some bundled root names as its predecessor
	byPartition := map[uint32][]string{}
	for id, v := range roots {
		named[v.Root.GetPrevRootId()] = true
		p := v.Root.GetPartition()
		byPartition[p] = append(byPartition[p], id)
	}
	partitions := make([]uint32, 0, len(byPartition))
	for p := range byPartition {
		partitions = append(partitions, p)
	}
	sort.Slice(partitions, func(i, j int) bool { return partitions[i] < partitions[j] })

	disp := func(id string) string { return escapeControl(clip(id)) }
	for _, p := range partitions {
		ids := byPartition[p]
		sort.Strings(ids)
		var starts []string // roots with no predecessor in the bundle
		for _, id := range ids {
			prev := roots[id].Root.GetPrevRootId()
			if _, embedded := roots[prev]; embedded || unpinned[prev] {
				continue
			}
			starts = append(starts, id)
		}
		switch {
		case len(starts) > 1:
			shown := make([]string, 0, maxDescribedPositions+1)
			for i, id := range starts {
				if i == maxDescribedPositions {
					shown = append(shown, fmt.Sprintf("and %d more", len(starts)-i))
					break
				}
				shown = append(shown, disp(id))
			}
			return fmt.Sprintf("partition %d has a gap: roots %s have no predecessor in this bundle", p, strings.Join(shown, ", "))
		case len(starts) == 1 && roots[starts[0]].Root.GetPrevRootId() != "" && !named[starts[0]] && len(unpinned) == 0:
			return fmt.Sprintf("partition %d: the predecessor of root %s is not embedded and no bundled root links to it", p, disp(starts[0]))
		}
	}
	return ""
}

func verifyChain(order []string, roots map[string]*VerifiedEnvelope, unpinned map[string]bool, requireChain bool) (ChainStatus, string) {
	hardFail, caveat, unpinnedPrev := false, false, false
	linksChecked := 0 // links whose predecessor is in the bundle and was compared
	firstFail := ""
	fail := func(id, why string) {
		if !hardFail {
			firstFail = fmt.Sprintf("root %s: %s", escapeControl(id), why)
		}
		hardFail = true
	}
	claimedBy := map[string]string{} // predecessor id -> the first root that names it
	for _, id := range order {
		cur := roots[id].Root
		prevID := cur.GetPrevRootId()
		if prevID == "" {
			continue // genesis
		}
		// A root has at most one successor. Two signed roots naming the same
		// predecessor are a fork, which only the signing key could have produced,
		// and it is visible whether or not the predecessor is in the bundle.
		if first, dup := claimedBy[prevID]; dup {
			fail(id, fmt.Sprintf("fork: root %s also names %s as its predecessor", escapeControl(first), escapeControl(prevID)))
		} else {
			claimedBy[prevID] = id
		}
		prev, ok := roots[prevID]
		if !ok {
			if unpinned[prevID] {
				// The predecessor IS in the bundle, signed by a key that is not
				// pinned. Pinning that key is what checks the link, so
				// RequireChain must not turn this into a failure: the outcome is
				// reported as an unknown key (exit 4), not as tampering.
				unpinnedPrev = true
			} else {
				caveat = true
			}
			continue
		}
		linksChecked++
		why := ""
		switch {
		case !bytes.Equal(cur.GetPrevRootHash(), prev.Root.GetRootHash()) || len(cur.GetPrevRootHash()) == 0:
			why = "prev_root_hash mismatch: chain link is broken"
		default:
			if o := checkRootOrdering(cur, prev.Root); o != "" {
				why = "chain ordering violated: " + o
			}
		}
		if why != "" {
			fail(id, why)
		}
	}
	// RequireChain turns the caveat into a failure only for a hole or an unlinked
	// root (see chainGap); an open old end, which every bundle of a record that
	// is not in a partition's first root has, stays a caveat.
	gap := ""
	if requireChain && caveat {
		gap = chainGap(roots, unpinned)
	}
	switch forks := partitionForkProblems(roots); {
	case hardFail:
		return ChainFailed, "one or more root chain links failed (first: " + firstFail + ")"
	case len(forks) > 0:
		// Whether or not any predecessor is embedded, and whatever --require-chain says.
		return ChainFailed, "chain fork detected: " + strings.Join(forks, "; ")
	case gap != "":
		return ChainFailed, "Options.RequireChain: " + gap
	case caveat:
		return ChainCaveat, "a root's predecessor is outside this bundle; its link cannot be checked offline"
	case unpinnedPrev:
		return ChainCaveat, "a root's predecessor is signed by a key you did not pin; its link cannot be checked until that key is pinned"
	case len(order) == 0 && len(unpinned) > 0:
		return ChainCaveat, "no root is signed by a pinned key, so no chain links could be checked"
	case len(order) == 0:
		return ChainCaveat, "no signed roots in the bundle, so no chain link was checked"
	case linksChecked == 0:
		// Every root claims to be the first. That is a claim, not evidence of
		// continuity: reporting "links verified" here would be vacuously true.
		return ChainCaveat, "no chain link was checked: every root claims genesis (no prev_root_id), so continuity with earlier roots is not shown"
	default:
		return ChainOK, "chain links verified"
	}
}

func anchorCommands(rootID string, refs *notaryv1.AnchorRefs, out map[string]string) {
	for _, ref := range refs.GetRefs() {
		if im := ref.GetImmudb(); im != nil {
			s := fmt.Sprintf("immudb database %s tx_id=%d", shellQuote(im.GetDatabase()), im.GetTxId())
			s += fmt.Sprintf("  # tx_hash=%s inclusion_proof_len=%d", hex.EncodeToString(im.GetTxHash()), len(im.GetInclusionProof()))
			out["immudb "+rootID] = s
		}
		if s3 := ref.GetS3(); s3 != nil {
			out["s3 "+rootID] = fmt.Sprintf("aws s3api head-object --bucket %s --key %s --version-id %s",
				shellQuote(s3.GetBucket()), shellQuote(s3.GetKey()), shellQuote(s3.GetVersionId()))
		}
	}
}

// anchorsOf returns the (at most one of each) immudb and s3 anchors of a root.
// More than one anchor of a kind for a root is reported as a conflict string.
func anchorsOf(refs *notaryv1.AnchorRefs) (im *notaryv1.ImmudbAnchor, s3 *notaryv1.S3Anchor, imProblem, s3Problem string) {
	for _, ref := range refs.GetRefs() {
		switch a := ref.GetAnchor().(type) {
		case *notaryv1.AnchorRef_Immudb:
			if im != nil {
				imProblem = "more than one immudb anchor for a single root"
			}
			im = a.Immudb
		case *notaryv1.AnchorRef_S3:
			if s3 != nil {
				s3Problem = "more than one s3 anchor for a single root"
			}
			s3 = a.S3
		}
	}
	return im, s3, imProblem, s3Problem
}

func countAnchors(statuses []AnchorStatus) AnchorCounts {
	c := AnchorCounts{Total: len(statuses)}
	for _, s := range statuses {
		switch s {
		case AnchorVerified:
			c.Verified++
		case AnchorConsistent:
			c.Consistent++
		case AnchorFailed:
			c.Failed++
		default:
			c.Skipped++
		}
	}
	return c
}

// VerifyBundle verifies a decoded VerificationBundle against the pinned notary
// keys. trustedNowMs is the verifier's trusted wall clock (epoch-ms), used for
// the retention floor. It returns an error only for input that cannot be
// verified at all: a nil Keyring or bundle, a wrong bundle type, or an
// unsupported schema_major; everything else is reported through the Result.
//
// Every signed root is verified as an envelope (rules 1 to 5). A record is
// proven by recomputing its leaf hash from the verbatim record_pb and folding
// its Merkle inclusion proof to the signed root_hash. The bundle must not mix
// hash_alg (rule 6). A record id that occurs at several positions is benign when
// every occurrence has the same leaf hash, and an anomaly otherwise (rule 7).
func VerifyBundle(bundle *notaryv1.VerificationBundle, keys *Keyring, trustedNowMs int64, opts Options) (Result, error) {
	if keys == nil {
		return Result{}, errors.New("verify: VerifyBundle requires a Keyring of pinned notary public keys (see NewKeyring)")
	}
	if bundle == nil {
		return Result{}, errors.New("verify: nil bundle")
	}
	if err := CheckBundleGate(bundle); err != nil {
		return Result{}, err
	}
	// A pin is compared only when its anchor is checked, so each one makes its
	// anchor mandatory: otherwise a stripped anchor would pass unexamined.
	if opts.ExpectedImmudbDatabase != "" {
		if opts.ImmudbPublicKey == nil {
			return Result{}, errors.New("verify: Options.ExpectedImmudbDatabase requires Options.ImmudbPublicKey (without it the immudb anchor is not checked and the pin would never be compared)")
		}
		opts.RequireAnchor.Immudb = true
	}
	if opts.ExpectedS3Bucket != "" {
		opts.RequireAnchor.S3 = true
	}

	res := Result{
		Roots:        map[string]*VerifiedEnvelope{},
		RootFailures: map[string]*EnvelopeError{},
		AnchorCmds:   map[string]string{},
	}

	// Signed roots: envelope rules 1 to 5, then the root id and digest lengths.
	rootAlgs := map[notaryv1.HashAlgorithm]bool{}
	idMismatch := map[string]*EnvelopeError{} // root id -> why its key is not its recomputed id
	for id, env := range bundle.GetSignedRoots() {
		v, err := VerifyEnvelope(keys, env, RootPayloadType)
		if err != nil {
			var ee *EnvelopeError
			if !errors.As(err, &ee) {
				// VerifyEnvelope reports every failure as an *EnvelopeError; if
				// that ever changes, a root must still fail, never drop out.
				ee = &EnvelopeError{Kind: FailMalformed, Detail: err.Error()}
			}
			res.RootFailures[id] = ee
			continue
		}
		if why := checkRootID(id, v.Root); why != "" {
			res.RootIDMismatches = append(res.RootIDMismatches, why)
			idMismatch[id] = &EnvelopeError{Kind: FailMalformed, Detail: why}
			continue
		}
		if why := checkRootStructure(v.Root); why != "" {
			res.RootFailures[id] = &EnvelopeError{Kind: FailMalformed, Detail: why}
			continue
		}
		res.Roots[id] = v
		rootAlgs[v.Root.GetHashAlg()] = true
	}
	sort.Strings(res.RootIDMismatches)
	res.RootSigMissing = len(bundle.GetSignedRoots()) == 0
	rootsOK := !res.RootSigMissing && len(res.RootFailures) == 0 && len(res.RootIDMismatches) == 0
	// A root signed by a key that is not pinned is not tampering evidence (after
	// a key rotation it is what every retired-key root looks like), so it is
	// told apart from the hard failures: if it is the only thing wrong the
	// verdict is ExitUnknownKey, and any hard failure still wins.
	unpinned := map[string]bool{}
	for id, ef := range res.RootFailures {
		if isUnpinnedKey(ef) {
			unpinned[id] = true
		}
	}
	hardRootsOK := !res.RootSigMissing && len(res.RootFailures) == len(unpinned) && len(res.RootIDMismatches) == 0

	// Rule 6: no hash_alg mixing across roots and records.
	algs := map[notaryv1.HashAlgorithm]bool{}
	for a := range rootAlgs {
		algs[a] = true
	}
	for _, rec := range bundle.GetRecords() {
		// An unsupported alg fails that record on its own; it is not "mixing".
		if auditcore.SupportedHashAlg(rec.GetHashAlg()) {
			algs[rec.GetHashAlg()] = true
		}
	}
	if len(algs) > 1 {
		names := make([]string, 0, len(algs))
		for a := range algs {
			names = append(names, a.String())
		}
		sort.Strings(names)
		res.HashAlgProblem = fmt.Sprintf("hash_alg mixed within the bundle: %v", names)
	}
	res.RootSigOK = rootsOK

	// Records.
	res.Records = make([]RecordResult, 0, len(bundle.GetRecords()))
	rejected := make(map[string]*EnvelopeError, len(res.RootFailures)+len(idMismatch))
	for id, ef := range res.RootFailures {
		rejected[id] = ef
	}
	for id, ef := range idMismatch {
		rejected[id] = ef
	}
	for _, rec := range bundle.GetRecords() {
		res.Records = append(res.Records, verifyRecord(rec, res.Roots, rejected))
	}
	res.Duplicates = classifyDuplicates(res.Records)
	flagPositionForks(res.Records)
	ids := map[string]bool{}
	for _, r := range res.Records {
		if r.RecordID != "" { // a record with no id fails on its own; it is not a distinct id
			ids[r.RecordID] = true
		}
	}
	res.DistinctRecords = len(ids)

	allVerified := len(res.Records) > 0
	for _, r := range res.Records {
		if r.Status != StatusVerified {
			allVerified = false
		}
	}

	// The auditor's expected record. One that is present but sits under a root
	// signed by an unpinned key is cannot-verify, not missing.
	expectedVerified, expectedUnverifiable := false, false
	if opts.ExpectedRecordID != "" {
		for i, r := range res.Records {
			if EmbeddedRecordID(bundle.GetRecords()[i].GetRecordPb()) != opts.ExpectedRecordID {
				continue
			}
			switch r.Status {
			case StatusVerified:
				expectedVerified = true
			case StatusUnverifiable:
				expectedUnverifiable = true
			}
		}
		res.ExpectedRecordMissing = !expectedVerified && !expectedUnverifiable
	}

	// requested_ids (unsigned): repeated entries are their own finding.
	if req := bundle.GetRequestedIds(); len(req) > 0 {
		res.RequestedPresent = true
		seen := make(map[string]int, len(req))
		for _, id := range req {
			seen[id]++
		}
		res.RequestedCount = len(seen)
		for id, n := range seen {
			if n > 1 {
				res.DuplicateRequested = append(res.DuplicateRequested, id)
			}
			if !ids[id] {
				res.MissingRequested = append(res.MissingRequested, id)
			}
		}
		for id := range ids {
			if seen[id] == 0 {
				res.Unrequested = append(res.Unrequested, id)
			}
		}
		sort.Strings(res.DuplicateRequested)
		sort.Strings(res.MissingRequested)
		sort.Strings(res.Unrequested)
	}

	// Chain, retention floor and anchors.
	order := orderedRoots(res.Roots)
	res.ChainStatus, res.ChainDetail = verifyChain(order, res.Roots, unpinned, opts.RequireChain)
	if len(order) == 0 {
		t := true
		res.FloorOK = &t
	} else {
		floorRoot := res.Roots[order[0]].Root
		for _, id := range order {
			if res.Roots[id].Root.GetNotaryTsTo() < floorRoot.GetNotaryTsTo() {
				floorRoot = res.Roots[id].Root
			}
		}
		res.FloorOK = auditcore.RootFloorOK(floorRoot, trustedNowMs)
		// The reported floor is the oldest root's alone, but rule 5 applies to
		// every root: an unspecified mode or unparsable duration on a newer one
		// is rejected too rather than ignored.
		for _, id := range order {
			if auditcore.RootFloorOK(res.Roots[id].Root, trustedNowMs) == nil {
				res.FloorOK = nil
				break
			}
		}
	}

	var immudbStatuses, s3Statuses []AnchorStatus
	var firstImmudb *ImmudbResult
	var firstS3 *S3Result
	anchorFail := false
	rootIDs := make([]string, 0, len(res.Roots))
	for id := range res.Roots {
		rootIDs = append(rootIDs, id)
	}
	sort.Strings(rootIDs)
	for _, id := range rootIDs {
		refs := bundle.GetAnchorRefs()[id]
		anchorCommands(id, refs, res.AnchorCmds)
		im, s3, imProblem, s3Problem := anchorsOf(refs)
		// A repeated anchor fails only its own backend; the other is judged normally.
		var ir ImmudbResult
		if imProblem != "" {
			ir = ImmudbResult{AnchorFailed, imProblem}
		} else {
			ir = VerifyImmudbAnchor(im, opts.ImmudbPublicKey, opts.RequireAnchor.Immudb, id, res.Roots[id], opts.ExpectedImmudbDatabase, opts.MaxAnchorDelay)
		}
		var sr S3Result
		if s3Problem != "" {
			sr = S3Result{AnchorFailed, s3Problem}
		} else {
			sr = VerifyS3Anchor(s3, opts.RequireAnchor.S3, res.Roots[id], opts.ExpectedS3Bucket)
		}
		bound := sr.Status == AnchorConsistent
		if bound && opts.RequireAnchor.S3 && !opts.AcceptS3ConsistencyOnly {
			// A required anchor that is only consistent cannot be shown to exist
			// offline, so it does not satisfy the requirement unless the caller
			// accepts that. The binding itself held, so the command below stays.
			sr = S3Result{AnchorFailed, s3ConsistencyOnlyDetail}
		}
		if !bound {
			// The command names a location from the unsigned anchor; offer it
			// only once the anchor's binding to the signed root was checked.
			delete(res.AnchorCmds, "s3 "+id)
		}
		immudbStatuses = append(immudbStatuses, ir.Status)
		s3Statuses = append(s3Statuses, sr.Status)
		if ir.Status == AnchorFailed && firstImmudb == nil {
			c := ir
			firstImmudb = &c
		}
		if sr.Status == AnchorFailed && firstS3 == nil {
			c := sr
			firstS3 = &c
		}
	}
	ic, sc := countAnchors(immudbStatuses), countAnchors(s3Statuses)
	res.ImmudbCounts, res.S3Counts = &ic, &sc
	switch {
	case ic.Failed > 0:
		res.ImmudbResult = &ImmudbResult{Status: AnchorFailed, Detail: firstImmudb.Detail}
		anchorFail = true
	case ic.State() == AnchorSetVerified:
		detail := fmt.Sprintf("immudb anchor verified for all %d root(s)", ic.Total)
		if opts.ExpectedImmudbDatabase == "" {
			detail += "; immudb database not pinned (no expected database supplied)"
		}
		res.ImmudbResult = &ImmudbResult{Status: AnchorVerified, Detail: detail}
	}
	switch {
	case sc.Failed > 0:
		res.S3Result = &S3Result{Status: AnchorFailed, Detail: firstS3.Detail}
		anchorFail = true
	case sc.State() == AnchorSetConsistent:
		detail := fmt.Sprintf("s3 anchor consistent with the bundle for all %d root(s) (S3 not contacted)", sc.Total)
		if opts.ExpectedS3Bucket == "" {
			detail += "; s3 bucket not pinned (no expected bucket supplied)"
		}
		res.S3Result = &S3Result{Status: AnchorConsistent, Detail: detail}
	}

	// One verdict drives both fields, so SetStatus and ExitCode cannot disagree.
	// A bundle with no records asserts nothing and is never complete.
	anyTampered := false
	verifiedRecords := 0
	for _, r := range res.Records {
		switch r.Status {
		case StatusTampered:
			anyTampered = true
		case StatusVerified:
			verifiedRecords++
		}
	}
	// hardFailed is everything that means "failed" other than a root signed by an
	// unpinned key. Such a root only ever makes a record unverifiable (never
	// tampered), so with no hard failure the bundle is either complete or has
	// nothing wrong but the missing key.
	hardFailed := anyTampered || !hardRootsOK || len(res.Records) == 0 ||
		res.HashAlgProblem != "" || anchorFail ||
		len(res.Conflicts()) > 0 || res.ExpectedRecordMissing ||
		res.ChainStatus == ChainFailed || res.FloorOK == nil ||
		len(res.DuplicateRequested) > 0 || len(res.MissingRequested) > 0 || len(res.Unrequested) > 0
	failed := hardFailed || !allVerified || !res.RootSigOK
	switch {
	case !failed:
		res.SetStatus, res.ExitCode = SetComplete, 0
	case !hardFailed && len(unpinned) > 0:
		res.SetStatus, res.ExitCode = SetIncomplete, ExitUnknownKey
		res.KeyMismatch = keyMismatch(keys, res.RootFailures, unpinned, verifiedRecords, opts.ExpectedRecordID != "", expectedVerified)
	default:
		res.SetStatus, res.ExitCode = SetIncomplete, 1
	}
	return res, nil
}

// keyMismatch builds the [KeyIDMismatch] for the roots in unpinned.
func keyMismatch(keys *Keyring, failures map[string]*EnvelopeError, unpinned map[string]bool, verifiedRecords int, expectedGiven, expectedVerified bool) *KeyIDMismatch {
	km := &KeyIDMismatch{PinnedKeyIDs: keys.IDs(), VerifiedRecords: verifiedRecords}
	needed := map[string]bool{}
	ids := make([]string, 0, len(unpinned))
	for id := range unpinned {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		km.Roots = append(km.Roots, UnpinnedRoot{RootID: id, KeyID: failures[id].KeyID})
		needed[failures[id].KeyID] = true
	}
	for k := range needed {
		km.NeededKeyIDs = append(km.NeededKeyIDs, k)
	}
	sort.Strings(km.NeededKeyIDs)
	if expectedGiven {
		km.ExpectedRecordVerified = &expectedVerified
	}
	return km
}
