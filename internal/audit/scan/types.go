//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"time"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// AnchorPointer is a partition's signed head pointer as stored in the anchor
// (S3 heads/<partition>.pb, immudb partition-N-latest): the verbatim serialized
// SignedEnvelope carrying a SignedHead, plus the fields decoded from its payload
// (spec "Signed head"). The anchor decoders only parse it structurally; whether
// it is authentic is decided by headAuthDetail, and nothing but an authentic
// head may drive the tail check, partition-count probe or tail recovery. The
// decoded fields are unauthenticated until then.
type AnchorPointer struct {
	RootID string
	// RootHash is the head's root_hash: the tip root's hash, which binds the
	// head to the root's bytes.
	RootHash []byte
	// HashAlg is the head's signed hash_alg.
	HashAlg notaryv1.HashAlgorithm
	ToSeq   int64
	// HeadTs is the epoch-ms instant the notary signed the head. Freshness
	// (trusted_now - HeadTs) is what bounds a rollback.
	HeadTs int64
	// NotaryTsTo is the head root's own signed notary_ts_to
	// -- distinct from ToSeq, the covered-range sequence position.
	// Scan step 5's tail check needs both: ToSeq alone can't distinguish "the
	// head is a later root outside the scanned window" (benign) from "roots
	// were withheld from inside it" (tamper) -- both look identical as
	// head.ToSeq > lastEnumerated.ToSeq. Comparing NotaryTsTo against the
	// window's toTS resolves the ambiguity: the tail check is only
	// verdict-bearing when NotaryTsTo falls inside [fromTS, toTS). Always
	// positive: the pointer decoders reject a pointer without a positive value.
	NotaryTsTo int64
	// Envelope is the serialized SignedEnvelope exactly as read from the anchor.
	// Its signature is verified over it by headAuthDetail.
	Envelope []byte
}

// MalformedHeadError reports an anchor head pointer that exists but cannot be
// used: its value is not a decodable signed envelope carrying a head, or it
// carries an invalid value. The pointer lives in a
// mutable object, so this is tamper evidence (or a corrupt store), not an
// infrastructure failure; the scan reports it as an `anchor-head` finding and
// continues. Reading the pointer at all (transport, authentication, server
// errors) fails with an ordinary error instead.
type MalformedHeadError struct {
	Partition int
	Detail    string
}

func (e *MalformedHeadError) Error() string {
	return fmt.Sprintf("anchor-head for partition %d is malformed: %s", e.Partition, e.Detail)
}

// EnumeratedRoot is one root returned by EnumerateRootsInWindow: its
// backend-assigned root-id (the key immudb's HTree / S3's WORM object anchors
// it under) and its decoded signed-root payload.
type EnumeratedRoot struct {
	RootID string
	// Envelope is the serialized SignedEnvelope exactly as stored in the anchor.
	// The anchors commit to these bytes, and the signature is verified over them
	// (rootSignatureDetail).
	Envelope []byte
	// Root is the envelope's decoded SignedRoot payload. It is UNAUTHENTICATED
	// until rootSignatureDetail has verified Envelope; anchor clients use it only
	// to enumerate and walk, and the scan reads its fields only alongside that
	// check. It is never nil.
	Root *notaryv1.SignedRoot
	// KeyTS is the timestamp embedded in the root's (unsigned) object key,
	// valid only when HasKeyTS is set (S3 tier). Callers must compare it to
	// the signed notary_ts_to before trusting either.
	KeyTS    int64
	HasKeyTS bool
	// Key is the full S3 object key the Envelope was listed under (S3 tier).
	// The WORM re-fetch uses it verbatim rather than rebuilding a key from the
	// signed fields, so a root planted under a foreign key is judged where it
	// sits and reported as a listing-mismatch instead of aborting the scan.
	Key string
	// VersionID is the S3 object version the Envelope was read from, when the
	// bucket reported one (S3 tier). The WORM re-fetch pins to it so the
	// object checked is the object inspected.
	VersionID string
}

// ErrAmbiguousRoot is returned (wrapped) by FetchRoot when more than one
// stored object matches the requested root id.
var ErrAmbiguousRoot = errors.New("multiple objects match one root id")

// AnchorProofResult is the outcome of verifying one root's own
// anchor-inclusion proof (scan step 3). It is recomputed directly from a live
// anchor fetch rather than trusted from a bundle's self-reported ref; for S3 it
// goes further than pkg/audit/verify, which only checks the bundle's own binding.
type AnchorProofResult struct {
	OK     bool
	Detail string
	// WORMExpired is set (with OK false) when every binding check passed and
	// the only failure is that the object's COMPLIANCE retain-until date has
	// passed under the trusted clock. The scan downgrades it to a note when
	// the root's own retention floor has also passed (provider protection
	// lapsed on schedule); otherwise it remains an anchor-proof finding.
	WORMExpired bool
}

// anchorDelayBounded is implemented by an anchor client that bounds how long
// after a root was sealed it may have been anchored (immudb). It is optional and
// separate from AnchorClient on purpose: the bound is applied inside the client
// and no other tier has one. The scan asks it only to record the bound in a
// checkpoint (see checkpointFingerprint); AnchorDelayBound returns the effective
// bound, 0 meaning no limit.
type anchorDelayBounded interface {
	AnchorDelayBound() time.Duration
}

// AnchorClient abstracts one anchor tier (immudb, S3, and potentially an
// independent witness tier in the future). The scan algorithm's own logic
// (contiguity, tail, coverage) is anchor-agnostic; only the way an anchor is
// reached differs.
type AnchorClient interface {
	// Tier is a short, human-readable label for this anchor's guarantee
	// level (e.g. "immudb:cryptographic-tamper-evidence",
	// "s3:provider-trusted-worm") -- deliberately an open string, not an
	// enum, so a future witness tier is additive.
	Tier() string

	// AnchorHead returns partition's signed head (the notary's attestation of
	// its latest root, refreshed periodically), or nil if the partition has
	// never anchored one. MUST return it exactly as stored and MUST NOT verify
	// it: authenticity is the scan's job (headAuthDetail), and a head that
	// fails it is reported, not silently dropped here. A head that cannot be
	// parsed strictly is a *MalformedHeadError. The notary writes the head
	// after the root it names, so it may lag the true latest root -- callers
	// must tolerate "enumerated > head" as
	// ordinary lag, never as tampering; only "enumerated < head" is the
	// genuine withholding signal.
	AnchorHead(ctx context.Context, partition int) (*AnchorPointer, error)

	// EnumerateRootsInWindow streams every root anchored under partition
	// whose notary_ts_to falls in [fromTS, toTS), ascending by notary_ts_to
	// (roots sharing a notary_ts_to may arrive in any order; the scan puts
	// such a run in chain order). The stream is lazy so a window of millions
	// of roots costs O(1) memory; the caller must Close it. MUST return an
	// error -- from this call or from the iterator's Next -- rather than
	// silently returning a truncated or empty stream on an infrastructure
	// failure: the caller cannot otherwise distinguish a genuinely empty
	// window from a masked read failure.
	EnumerateRootsInWindow(ctx context.Context, partition int, fromTS, toTS int64) (RootIterator, error)

	// VerifyAnchorProof cryptographically validates root's own
	// anchor-inclusion proof: immudb's 4-part inclusion/state-signature/
	// ALH-binding/entry-hash-binding check, or S3's WORM object-lock +
	// server-computed content checksum binding. pubKey is the anchor's own
	// out-of-band trust root (immudb server signing key; unused for S3).
	VerifyAnchorProof(ctx context.Context, root EnumeratedRoot, pubKey interface{}) (AnchorProofResult, error)

	// FetchRoot fetches the single signed root named rootID under partition
	// (immudb: verifiable get; S3: per-root-id lookup), or (nil, nil) when
	// it does not exist. Used to cross-check the unauthenticated head
	// pointer against the root it names.
	FetchRoot(ctx context.Context, partition int, rootID string) (*EnumeratedRoot, error)

	// AnchorRef fetches and assembles the AnchorRef (an immudb or s3 anchor)
	// for root -- the same material VerifyAnchorProof cryptographically checks,
	// exposed so a counter-example bundle can carry genuine, independently
	// re-verifiable proof material rather than a bare re-assertion.
	AnchorRef(ctx context.Context, root EnumeratedRoot) (*notaryv1.AnchorRef, error)

	// FirstRootAtOrAfter is a discovery hint: the first root listed under
	// partition with notary_ts_to >= ts, or nil when none is listed. It is
	// untrusted (the trailing-edge check verifies whatever it returns against
	// the root's own signature and anchor proof and walks back along signed
	// prev_root_id links), and it must not consult the head pointer, which can
	// lag the index. MUST return an error rather than nil on an infrastructure
	// failure.
	FirstRootAtOrAfter(ctx context.Context, partition int, ts int64) (*EnumeratedRoot, error)

	// MaxTrailingWalkSteps bounds the prev_root_id hops the trailing-edge check
	// takes back from the first root after the window. Normally zero or one; more
	// only when the untrusted discovery index hides roots, and exceeding it is a
	// listing-mismatch finding. It is the anchor's to set because what a hop costs
	// is the anchor's: a hop that lists a whole prefix (S3) justifies a small
	// bound, one that is a single verified read (immudb) a large one, and a bound
	// too small for the cheap case turns an honest index lag into a false finding.
	// MUST be at least 1.
	MaxTrailingWalkSteps() int
}

// LeafRow is one row from GET /api/v1/notary/leaves?root_id=<id> -- the
// ordered leaf set sealed under one batch root (scan step 7). LeafHashB64 is the
// record's content hash (a digest of its record bytes under the root's hash_alg;
// its length is never assumed, always taken from the signed root).
type LeafRow struct {
	ID          string
	Seq         int64
	LeafIndex   int64
	LeafHashB64 string
}

// RecordExistenceRow is one row from POST /api/v1/notary/record-existence --
// per-id presence in the notary's access-record store, retention-floor-aware (scan step 8).
type RecordExistenceRow struct {
	ID string
	// Found is true when the record is present in the notary's access-record
	// store. LeafHashB64 is the leaf hash the proxy reports for it: the sealed
	// hash from its leaf index, not a hash of the stored bytes.
	Found       bool
	LeafHashB64 string
	// RecordPBGzB64 is the record's stored bytes, exactly as persisted
	// (standard base64 of the gzipped protobuf), or empty when the row carried
	// none. Untrusted: the scan gunzips and hashes it itself and compares the
	// digest with the anchor-verified leaf hash (checkRecordContent). Empty on
	// every row when the request set skip_content.
	RecordPBGzB64 string
	// Oversized is set when the row's NDJSON line exceeded the per-line cap
	// and was drained unread (only ID, best effort, is populated); the scan
	// reports it as a record-content finding.
	Oversized bool
	// AuthorizedAbsent is the notary proxy's own claim about whether the
	// absence is expected (retention has expired). INFORMATIONAL ONLY: it comes from the system
	// being audited, so the scan never uses it to excuse an absence -- it
	// derives authorization itself from the anchored root's retention
	// and notary_ts_to and the verifier's trusted clock (scan step 8).
	AuthorizedAbsent *bool
}

// Finding is one discrepancy the scan surfaced, with enough context to build
// a counter-example bundle (BuildCounterExampleBundle) for a "batch-density",
// "record-existence" or "record-content" finding.
type Finding struct {
	// Kind says what was found; see FindingKind for the list and the step that
	// raises each. A KindChain finding also covers an enumeration that is not
	// ascending by notary_ts_to.
	Kind      FindingKind `json:"kind"`
	Partition int         `json:"partition"`
	RootID    string      `json:"root_id,omitempty"`
	// Offset and LeafIndex are populated for a batch-density/record-existence
	// finding -- the pinpointed (partition, offset, leaf_index, root_id)
	// counter-example.
	Offset    *int64 `json:"offset,omitempty"`
	LeafIndex *int64 `json:"leaf_index,omitempty"`
	RecordID  string `json:"record_id,omitempty"`
	Detail    string `json:"detail"`
	// DivergentLeaves is set for the finding raised when one record id is sealed
	// at several leaf indexes with different leaf hashes: every such leaf index,
	// ascending. The counter-example bundle carries each of those leaves.
	DivergentLeaves []int64 `json:"divergent_leaf_indexes,omitempty"`
	// ContentDecoded is set only for a "record-content" finding whose stored
	// bytes decoded but did not hash to the anchor-verified leaf hash. The
	// bytes are deliberately not retained (a scan may raise millions of
	// findings); the counter-example builder re-fetches them via
	// FetchStoredRecord so `mpe audit bundle verify` can re-derive the
	// mismatch independently.
	ContentDecoded bool `json:"content_decoded,omitempty"`
}

// PartitionSummary is one partition's scan tally, rolled up into Result.
type PartitionSummary struct {
	Partition      int
	RootsWalked    int
	LeavesCensused int
	// Idle is true when the partition enumerated zero roots in the window, has
	// an anchor-head, and neither the trailing-edge check nor scan step 6
	// raised a finding for it -- an idle partition, not a drop.
	Idle bool
	// HeadOutsideWindow is true when this partition's anchor-head falls
	// outside [FromTS, ToTS). This is a scope note, not a
	// finding. Step 5's head comparison is not verdict-bearing then; the
	// trailing-edge check (checkTrailingEdge) covers the window's tail
	// instead, by chaining the first root after the window to the last
	// enumerated root.
	HeadOutsideWindow bool
	// HeadAgeMs is the age of the partition's authentic head against the
	// trusted clock (TrustedNowMs - head_ts); nil when the partition has no
	// usable head.
	HeadAgeMs *int64
	// NonLeafOffsets counts partition offsets inside the partition's scanned
	// roots, or at the seams between adjacent roots, that carry no leaf
	// (transaction markers, refused or already-sealed records). It is
	// informational and never produces a finding (see "Ordering and offsets"
	// in the audit integrity specification): the roots commit to the leaves they
	// cover and the prev_root_hash chain commits to the set of roots, neither
	// depending on offset density.
	NonLeafOffsets int64
	// RecordsContentVerified counts the found records whose stored bytes were
	// gunzipped, hashed and matched against the anchor-verified leaf hash.
	RecordsContentVerified int
	// ResumedFrom is the boundary root this partition's scan continued after,
	// when it was resumed from a checkpoint mid-partition; the roots before it
	// were verified by an earlier run.
	ResumedFrom *Boundary
	// Restored is true when the whole partition was verified by an earlier run
	// and carried over from the checkpoint.
	Restored bool
}

// Result is the outcome of Scan.
type Result struct {
	// ExitCode is 0 for a clean scan and 2 when there are one or more findings.
	// Errors (exit 3) are returned as errors, not recorded here.
	ExitCode         int
	PartitionsWalked int
	RootsWalked      int
	LeavesCensused   int
	// ContentVerified is true when the scan checked stored record content
	// (the default) and false under Config.SkipContent. When false, a clean
	// result attests record EXISTENCE only, never content integrity.
	ContentVerified bool
	// RecordsContentVerified is the total across every partition (see
	// PartitionSummary.RecordsContentVerified).
	RecordsContentVerified int
	// NonLeafOffsets is the informational total across every partition (see
	// PartitionSummary.NonLeafOffsets); it never affects ExitCode.
	NonLeafOffsets int64
	// VerdictTier summarizes which anchor tier(s) backed this scan (e.g.
	// "immudb:cryptographic-tamper-evidence") -- deliberately open-ended,
	// mirroring AnchorClient.Tier.
	VerdictTier string
	Partitions  []PartitionSummary
	// Findings is empty on a clean scan: the first Config.MaxFindingsInMemory
	// findings (default DefaultMaxFindingsInMemory), grouped by partition.
	// It is a capped sample -- FindingsTotal is authoritative, and
	// Config.FindingSink receives them all. ExitCode == 2 iff
	// FindingsTotal > 0.
	Findings []Finding
	// StoppedEarly is true when Config.FailFast cut the scan short at its
	// first finding: the window was not fully scanned, so FindingsTotal and
	// the other counts are lower bounds.
	StoppedEarly bool
	// Aborted is true when the scan ended on an error (infrastructure failure
	// or interruption) after findings had already been raised. Scan then
	// returns this partial Result together with the error, so tamper evidence
	// already collected is never discarded: ExitCode is 2, and FindingsTotal
	// and the other counts are lower bounds.
	Aborted bool
	// FindingsTotal counts every finding raised, retained or not.
	FindingsTotal int
	// FindingsByKind tallies FindingsTotal by Finding.Kind.
	FindingsByKind map[string]int
	// FindingsTruncated is true when Findings holds fewer than FindingsTotal.
	FindingsTruncated bool
	// Pinpointed is the first finding a counter-example bundle can be built
	// around (batch-density, record-existence, record-content), retained
	// even when it falls past the in-memory cap. Nil when there is none.
	Pinpointed *Finding
	// AttestedPartitionCount is the widest partition_count attested by any
	// root in the requested partitions; 0 means none was learned (e.g. every
	// requested partition is idle). Advisory: it may be stale for a recently
	// added partition.
	AttestedPartitionCount int64
	// AllPartitions is true when the partition set was resolved by the scan
	// (Config.AllPartitions) rather than requested explicitly.
	AllPartitions bool
	// UnscannedPartitions lists partitions in [0, AttestedPartitionCount)
	// that were not requested and so were never examined. Informational.
	UnscannedPartitions []int
	// Notes are informational and never affect ExitCode (e.g. a requested
	// partition that has never anchored).
	Notes []string
	// Resumed is true when the scan continued from an earlier run's
	// checkpoint: its verdict then combines every segment's.
	Resumed bool
	// Segments lists every run of a checkpointed scan, this one last.
	Segments []Segment
	// CheckpointPath is the checkpoint file, when one was kept.
	CheckpointPath string
}
