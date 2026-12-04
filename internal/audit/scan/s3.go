//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// s3VersionLister is the optional ListObjectVersions half of the S3 API (the
// real client has it). Without it delete markers cannot be checked.
type s3VersionLister interface {
	ListObjectVersions(ctx context.Context, in *s3.ListObjectVersionsInput, optFns ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error)
}

// s3API is the subset of *s3.Client this package calls, so tests can supply
// a fake without a real S3/MinIO endpoint.
type s3API interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
}

// S3Client is a direct client for the S3-compatible (AWS S3, MinIO, Ceph
// RGW, ...) WORM anchor, reading the key layout the audit integrity
// specification ("S3 layout") defines. Every root and head object is the
// verbatim serialized SignedEnvelope:
// roots/<partition>/<19-digit-zero-padded-notary_ts_to>-<root_id>.pb,
// enumerated via ListObjectsV2(prefix, start-after); the per-partition
// signed head at heads/<partition>.pb (outside roots/, so root enumeration
// never meets it).
type S3Client struct {
	Client s3API
	Bucket string
	// Now supplies the instant an object-lock retain-until date is compared
	// with. It should be the verifier's trusted clock (Config.TrustedNowMs),
	// so that WORM and retention decisions agree; nil selects the wall clock.
	Now func() time.Time
}

func (c *S3Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *S3Client) Tier() string { return "s3:provider-trusted-worm" }

const notaryTsPadWidth = auditcore.NotaryTSPadWidth

func padNotaryTS(ts int64) string { return auditcore.PadNotaryTS(ts) }

func rootsPrefix(partition int) string {
	return "roots/" + strconv.Itoa(partition) + "/"
}

func objectKey(partition int, notaryTsTo int64, rootID string) string {
	return auditcore.S3RootKey(uint32(partition), notaryTsTo, rootID) // #nosec G115 -- partition is bounded by the signed partition_count
}

func headObjectKey(partition int) string {
	return "heads/" + strconv.Itoa(partition) + ".pb"
}

// listCursor guards a paginated listing against a server that does not advance.
// The endpoint is the operator's, so a repeated continuation token, or keys that
// do not increase, must end the scan with an error, not loop forever or grow
// without bound.
type listCursor struct {
	op   string
	last string
	used map[string]struct{}
}

// newListCursor starts a guard for operation op. after is the key the listing
// starts after, or empty.
func newListCursor(op, after string) *listCursor {
	return &listCursor{op: op, last: after, used: map[string]struct{}{}}
}

// key records the next listed key, which S3 lists in strictly increasing order.
func (l *listCursor) key(k string) error {
	if k <= l.last && l.last != "" {
		return fmt.Errorf("s3: %s: listing is not in increasing key order (%q follows %q); refusing to continue", l.op, k, l.last)
	}
	l.last = k
	return nil
}

// next records the continuation token or marker a truncated page returned. One
// already used means the listing is not advancing.
func (l *listCursor) next(token string) error {
	if _, dup := l.used[token]; dup {
		return fmt.Errorf("s3: %s: listing repeated a continuation token; refusing to continue", l.op)
	}
	l.used[token] = struct{}{}
	return nil
}

// ErrMalformedRootKey marks an object under a partition's roots/ prefix that
// is not a root object. Enumeration fails on it rather than skipping: a key
// that should have been a root must never vanish without a signal. (The head
// lives under heads/, so nothing under roots/ is legitimately ignored.)
var ErrMalformedRootKey = errors.New("malformed root object key")

// malformedKeyFinding is the finding for an ErrMalformedRootKey: an object under
// a partition's roots/ prefix that is not named like a root. The listing is
// unsigned, so such an object is reported rather than believed, and it never
// aborts the scan: an attacker able to write to the bucket must not be able to
// turn a verdict into an error.
func malformedKeyFinding(partition int, err error) Finding {
	return Finding{
		Kind: KindListingMismatch, Partition: partition,
		Detail: fmt.Sprintf("the anchor lists an object under this partition's root prefix that is not a root key (%v) -- a planted, renamed or corrupt object", err),
	}
}

// parseRootKey is the single parser for root object keys under prefix
// (roots/<partition>/<19-digit-ts>-<root_id>.pb). It returns an
// ErrMalformedRootKey error for any key that doesn't have the root shape.
func parseRootKey(prefix, key string) (rootID string, ts int64, err error) {
	bad := func(why string) (string, int64, error) {
		return "", 0, fmt.Errorf("%w: %q: %s", ErrMalformedRootKey, key, why)
	}
	if !strings.HasPrefix(key, prefix) {
		return bad("outside partition prefix")
	}
	suffix := key[len(prefix):]
	if len(suffix) < notaryTsPadWidth+1 || suffix[notaryTsPadWidth] != '-' {
		return bad("expected <19-digit-ts>-<root_id>.pb")
	}
	tsStr := suffix[:notaryTsPadWidth]
	for _, r := range tsStr {
		if r < '0' || r > '9' {
			return bad("non-digit in timestamp")
		}
	}
	ts, perr := strconv.ParseInt(tsStr, 10, 64)
	if perr != nil {
		return bad("timestamp out of range")
	}
	rest := suffix[notaryTsPadWidth+1:]
	rootID = strings.TrimSuffix(rest, ".pb")
	if rootID == rest {
		return bad("missing .pb suffix")
	}
	if rootID == "" {
		return bad("empty root id")
	}
	return rootID, ts, nil
}

// rootKeyToNotaryTS returns the timestamp of a well-formed root key; used for
// a key already selected by enumeration.
func rootKeyToNotaryTS(prefix, key string) (int64, bool) {
	_, ts, err := parseRootKey(prefix, key)
	return ts, err == nil
}

func (c *S3Client) getObject(ctx context.Context, key string) ([]byte, error) {
	body, _, err := c.getObjectVersioned(ctx, key)
	return body, err
}

// getObjectVersioned is getObject plus the version id S3 reported ("" for an
// unversioned bucket), so callers can pin a later re-fetch to what they read.
func (c *S3Client) getObjectVersioned(ctx context.Context, key string) ([]byte, string, error) {
	out, err := c.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &c.Bucket, Key: &key})
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = out.Body.Close() }()
	body, err := readAllLimited(out.Body, maxAnchorObjectBytes)
	if err != nil {
		return nil, "", err
	}
	versionID := ""
	if out.VersionId != nil {
		versionID = *out.VersionId
	}
	return body, versionID, nil
}

func (c *S3Client) AnchorHead(ctx context.Context, partition int) (*AnchorPointer, error) {
	key := headObjectKey(partition)
	body, err := c.getObject(ctx, key)
	if err != nil {
		if isS3NotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("s3: anchor-head: get-object failed for %q: %w", key, err)
	}
	return parseSignedHead(partition, fmt.Sprintf("object %q", key), body)
}

// s3MaxTrailingWalkSteps bounds the trailing-edge walk on S3. A healthy
// partition needs zero or one hop (the first root after the window chains
// straight to the last enumerated root). It is small because each hop's
// FetchRoot lists the whole partition prefix (see S3Client.FetchRoot): a hostile
// index could otherwise cost 1,000 full-prefix listings per partition.
const s3MaxTrailingWalkSteps = 100

// MaxTrailingWalkSteps implements AnchorClient.MaxTrailingWalkSteps.
func (c *S3Client) MaxTrailingWalkSteps() int { return s3MaxTrailingWalkSteps }

// FetchRoot implements AnchorClient.FetchRoot. S3 keys embed notary_ts_to,
// which a pointer may lie about, so this lists the partition prefix and
// matches on the root-id suffix (the per-root-id index).
//
// Deliberately NOT narrowed by a key-timestamp prefix: FetchRoot receives no
// timestamp, the only candidates are the pointer's (untrusted) claim, and the
// full listing is what lets the scan see a planted second key for the same
// root-id (ErrAmbiguousRoot). A narrowed lookup would trade that tamper signal
// for fewer LIST calls; revisit only with a trusted timestamp source.
//
// The listing is deliberately NOT cached across calls. A cache would have to
// hold one entry per root of the partition (millions on a long retention, none
// of it counted against MaxMemoryBytes), and a snapshot taken once would go
// stale during a long scan: a second key planted after the snapshot would be
// invisible and a miss could not be told from a root written since, so every
// miss would need a re-list anyway. The cost is bounded instead at its source:
// a healthy scan calls FetchRoot a handful of times per partition, and the
// trailing-edge walk, the only caller that can loop, is capped at
// s3MaxTrailingWalkSteps hops (100). The root fetched is still read with a live
// GET, so what the scan verifies is always the object's current content.
func (c *S3Client) FetchRoot(ctx context.Context, partition int, rootID string) (*EnumeratedRoot, error) {
	prefix := rootsPrefix(partition)
	var token *string
	var matches []string
	cur := newListCursor("fetch-root", "")
	for {
		in := &s3.ListObjectsV2Input{Bucket: &c.Bucket, Prefix: &prefix, ContinuationToken: token}
		out, err := c.Client.ListObjectsV2(ctx, in)
		if err != nil {
			return nil, fmt.Errorf("s3: fetch-root: list-objects-v2 failed: %w", err)
		}
		for _, obj := range out.Contents {
			if obj.Key == nil {
				return nil, errors.New("s3: fetch-root: listing entry has no key")
			}
			if err := cur.key(*obj.Key); err != nil {
				return nil, err
			}
			id, _, err := parseRootKey(prefix, *obj.Key)
			if err != nil {
				return nil, fmt.Errorf("s3: fetch-root: %w", err)
			}
			if id != rootID {
				continue
			}
			matches = append(matches, *obj.Key)
			if len(matches) > 1 {
				// Ambiguous whatever else is listed; do not keep paging.
				return c.loadMatchedRoot(ctx, prefix, rootID, matches)
			}
		}
		if out.IsTruncated == nil || !*out.IsTruncated {
			return c.loadMatchedRoot(ctx, prefix, rootID, matches)
		}
		if out.NextContinuationToken == nil {
			return nil, fmt.Errorf("s3: list-objects reported IsTruncated without a NextContinuationToken; refusing to re-list page 1")
		}
		if err := cur.next(*out.NextContinuationToken); err != nil {
			return nil, err
		}
		token = out.NextContinuationToken
	}
}

// loadMatchedRoot loads the single object among matches (every key whose
// root-id suffix equals rootID). Zero matches is (nil, nil); more than one is
// an ErrAmbiguousRoot, never "first wins" -- an attacker able to plant a key
// must not be able to choose which copy is believed.
func (c *S3Client) loadMatchedRoot(ctx context.Context, prefix, rootID string, matches []string) (*EnumeratedRoot, error) {
	switch len(matches) {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, fmt.Errorf("s3: fetch-root: %w: root id %q matches %d keys (%q ...)", ErrAmbiguousRoot, rootID, len(matches), matches[0])
	}
	key := matches[0]
	body, versionID, err := c.getObjectVersioned(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("s3: fetch-root: get-object failed for %q: %w", key, err)
	}
	r := decodeRootEnvelope(rootID, body)
	r.KeyTS, r.HasKeyTS = rootKeyToNotaryTS(prefix, key)
	r.VersionID, r.Key = versionID, key
	return &r, nil
}

// isS3NotFound reports whether err is an S3 "no such key" condition. Kept as
// a narrow helper (rather than a generic status-code check) since the SDK
// surfaces this a few different ways depending on transport.
func isS3NotFound(err error) bool {
	var nsk *types.NoSuchKey
	if errors.As(err, &nsk) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound":
			return true
		}
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotFound {
		return true
	}
	return false
}

// EnumerateRootsInWindow lists roots/<partition>/ object keys with
// notary_ts_to in [fromTS, toTS), paginating ListObjectsV2 lazily and stopping
// as soon as a page reaches the toTS boundary.
// Each root object is fetched as the caller pulls it, so memory is one
// listing page plus one root however large the window is.
func (c *S3Client) EnumerateRootsInWindow(_ context.Context, partition int, fromTS, toTS int64) (RootIterator, error) {
	prefix := rootsPrefix(partition)
	startAfter := prefix + padNotaryTS(fromTS)

	var (
		page     []string // keys of the current listing page not yet yielded
		token    *string
		listed   bool // at least one page requested
		finished bool // no further page to request
		cur      = newListCursor("enumerate-roots-in-window", startAfter)
	)
	// nextKey returns the next in-window key, listing another page when the
	// current one is used up.
	nextKey := func(ctx context.Context) (string, bool, error) {
		for len(page) == 0 {
			if finished {
				return "", false, nil
			}
			in := &s3.ListObjectsV2Input{Bucket: &c.Bucket, Prefix: &prefix}
			if listed {
				in.ContinuationToken = token
			} else {
				in.StartAfter = &startAfter
			}
			listed = true
			out, err := c.Client.ListObjectsV2(ctx, in)
			if err != nil {
				return "", false, fmt.Errorf("s3: enumerate-roots-in-window: list-objects-v2 failed: %w", err)
			}
			for _, obj := range out.Contents {
				if obj.Key == nil {
					return "", false, errors.New("s3: enumerate-roots-in-window: listing entry has no key")
				}
				key := *obj.Key
				if err := cur.key(key); err != nil {
					return "", false, err
				}
				_, ts, err := parseRootKey(prefix, key)
				if err != nil {
					return "", false, fmt.Errorf("s3: enumerate-roots-in-window: %w", err)
				}
				if ts >= toTS {
					finished = true
					break
				}
				page = append(page, key)
			}
			if finished {
				continue
			}
			if out.IsTruncated == nil || !*out.IsTruncated {
				finished = true
				continue
			}
			if out.NextContinuationToken == nil {
				return "", false, fmt.Errorf("s3: enumerate-roots-in-window: list reported IsTruncated without a NextContinuationToken; refusing to re-list page 1")
			}
			if err := cur.next(*out.NextContinuationToken); err != nil {
				return "", false, err
			}
			token = out.NextContinuationToken
		}
		key := page[0]
		page = page[1:]
		return key, true, nil
	}

	return &funcRoots{next: func(ctx context.Context) (EnumeratedRoot, bool, error) {
		key, ok, err := nextKey(ctx)
		if err != nil || !ok {
			return EnumeratedRoot{}, false, err
		}
		rootID, keyTS, err := parseRootKey(prefix, key)
		if err != nil {
			return EnumeratedRoot{}, false, fmt.Errorf("s3: enumerate-roots-in-window: %w", err)
		}
		body, versionID, err := c.getObjectVersioned(ctx, key)
		if err != nil {
			return EnumeratedRoot{}, false, fmt.Errorf("s3: enumerate-roots-in-window: get-object failed for %q: %w", key, err)
		}
		r := decodeRootEnvelope(rootID, body)
		r.VersionID, r.Key, r.KeyTS, r.HasKeyTS = versionID, key, keyTS, true
		return r, true, nil
	}}, nil
}

// FirstRootAtOrAfter lists roots/<partition>/ from ts onward and returns the
// first root object with notary_ts_to >= ts, or nil when there is none. Used
// by the scan's trailing-edge check; the result is verified by the caller.
func (c *S3Client) FirstRootAtOrAfter(ctx context.Context, partition int, ts int64) (*EnumeratedRoot, error) {
	prefix := rootsPrefix(partition)
	startAfter := prefix + padNotaryTS(ts)
	var token *string
	cur := newListCursor("first-root-at-or-after", startAfter)
	for {
		in := &s3.ListObjectsV2Input{Bucket: &c.Bucket, Prefix: &prefix}
		if token != nil {
			in.ContinuationToken = token
		} else {
			in.StartAfter = &startAfter
		}
		out, err := c.Client.ListObjectsV2(ctx, in)
		if err != nil {
			return nil, fmt.Errorf("s3: first-root-at-or-after: list-objects-v2 failed: %w", err)
		}
		for _, obj := range out.Contents {
			if obj.Key == nil {
				return nil, errors.New("s3: first-root-at-or-after: listing entry has no key")
			}
			key := *obj.Key
			if err := cur.key(key); err != nil {
				return nil, err
			}
			rootID, kts, err := parseRootKey(prefix, key)
			if err != nil {
				return nil, fmt.Errorf("s3: first-root-at-or-after: %w", err)
			}
			if kts < ts {
				continue
			}
			body, versionID, err := c.getObjectVersioned(ctx, key)
			if err != nil {
				return nil, fmt.Errorf("s3: first-root-at-or-after: get-object failed for %q: %w", key, err)
			}
			r := decodeRootEnvelope(rootID, body)
			r.VersionID, r.Key, r.KeyTS, r.HasKeyTS = versionID, key, kts, true
			return &r, nil
		}
		if out.IsTruncated == nil || !*out.IsTruncated {
			return nil, nil
		}
		if out.NextContinuationToken == nil {
			return nil, fmt.Errorf("s3: first-root-at-or-after: list reported IsTruncated without a NextContinuationToken")
		}
		if err := cur.next(*out.NextContinuationToken); err != nil {
			return nil, err
		}
		token = out.NextContinuationToken
	}
}

// s3ProofFetch is the outcome of re-fetching a root's WORM object for
// binding verification: the fetched bytes' own server-computed checksum, the
// object's WORM (object-lock) state, and its version-id (for a
// version-pinned anchor_refs.s3 ref).
type s3ProofFetch struct {
	key               string
	versionID         string
	checksumSHA256B64 string
	ok                bool
	wormExpired       bool
	detail            string
}

// fetchAndCheckProof refetches the exact WORM object root was anchored at,
// requiring the S3-computed checksum(SHA256) of the returned bytes
// (validated server-side by S3/MinIO at upload and echoed back on every
// GetObject) to match a fresh recompute over the same bytes -- proving the
// object handed back on THIS read is bit-for-bit what the server
// independently checksummed at write time -- and requiring active WORM
// protection (Object Lock COMPLIANCE mode with a still-future retain-until
// date, or, for a retain-all-policy root, alternatively an active legal hold) to genuinely
// be set on this specific object, not merely configured at the bucket level.
func (c *S3Client) fetchAndCheckProof(ctx context.Context, root EnumeratedRoot) (s3ProofFetch, error) {
	key := objectKey(int(root.Root.GetPartition()), root.Root.GetNotaryTsTo(), root.RootID)
	if root.Key != "" {
		key = root.Key
	}

	in := &s3.GetObjectInput{
		Bucket:       &c.Bucket,
		Key:          &key,
		ChecksumMode: types.ChecksumModeEnabled,
	}
	// Pin to the version that was inspected: a COMPLIANCE lock stops a
	// version being deleted but not a new version being layered over the key,
	// and an unpinned read would return that newer object.
	if root.VersionID != "" {
		in.VersionId = &root.VersionID
	}
	out, err := c.Client.GetObject(ctx, in)
	if err != nil {
		return s3ProofFetch{}, fmt.Errorf("get-object failed for %q: %w", key, err)
	}
	defer func() { _ = out.Body.Close() }()

	versionID := ""
	if out.VersionId != nil {
		versionID = *out.VersionId
	}

	body, err := readAllLimited(out.Body, maxAnchorObjectBytes)
	if err != nil {
		// The SDK validates the body against the server's checksum header as it
		// is read and reports a mismatch as a read error. Bytes that do not hash
		// to the server's own record are evidence against the anchor, so that is
		// a failed proof, not an infrastructure error. The SDK's error type is
		// unexported, so the message is matched; TestS3RealClientChecksumMismatchIsAFailedProof
		// runs the real client and fails if an SDK upgrade changes it.
		if strings.Contains(err.Error(), "checksum did not match") {
			return s3ProofFetch{key: key, versionID: versionID, ok: false,
				detail: "s3 object's server-side checksum does not match the fetched bytes: " + err.Error()}, nil
		}
		return s3ProofFetch{}, fmt.Errorf("read body failed for %q: %w", key, err)
	}

	if root.VersionID != "" && versionID != root.VersionID {
		return s3ProofFetch{key: key, versionID: versionID, ok: false,
			detail: fmt.Sprintf("s3 returned version %q but the inspected root was read from version %q", versionID, root.VersionID)}, nil
	}

	if out.ChecksumSHA256 == nil {
		return s3ProofFetch{key: key, versionID: versionID, ok: false,
			detail: "s3 object carries no server-side ChecksumSHA256 (uploaded without checksum validation); cannot bind fetched bytes to the server's own record"}, nil
	}
	sum := sha256.Sum256(body)
	computed := base64.StdEncoding.EncodeToString(sum[:])
	if computed != *out.ChecksumSHA256 {
		return s3ProofFetch{key: key, versionID: versionID, checksumSHA256B64: *out.ChecksumSHA256, ok: false,
			detail: "s3 object's server-side ChecksumSHA256 does not match the fetched bytes"}, nil
	}

	// The bytes must be the very envelope being verified; a valid, locked
	// object holding some other content proves nothing about root.
	if !bytes.Equal(body, root.Envelope) {
		return s3ProofFetch{key: key, versionID: versionID, checksumSHA256B64: *out.ChecksumSHA256, ok: false,
			detail: "s3 object's bytes are not the signed root envelope being verified"}, nil
	}

	retainAll := root.Root.GetRetention().GetMode() == notaryv1.RetentionPolicy_RETAIN_ALL
	// COMPLIANCE mode with a future retain-until date is a valid WORM
	// guarantee for every policy; a retain-all root may alternatively be held
	// by an active legal hold (which has no expiry).
	worm := out.ObjectLockMode == types.ObjectLockModeCompliance &&
		out.ObjectLockRetainUntilDate != nil &&
		out.ObjectLockRetainUntilDate.After(c.now())
	if !worm && retainAll {
		worm = out.ObjectLockLegalHoldStatus == types.ObjectLockLegalHoldStatusOn
	}
	if !worm {
		expired := out.ObjectLockMode == types.ObjectLockModeCompliance &&
			out.ObjectLockRetainUntilDate != nil &&
			!out.ObjectLockRetainUntilDate.After(c.now())
		return s3ProofFetch{key: key, versionID: versionID, checksumSHA256B64: *out.ChecksumSHA256, ok: false, wormExpired: expired,
			detail: "s3 object is not under active WORM protection (missing/expired object-lock retention or legal hold)"}, nil
	}

	return s3ProofFetch{key: key, versionID: versionID, checksumSHA256B64: *out.ChecksumSHA256, ok: true,
		detail: "s3 object checksum + active WORM protection verified"}, nil
}

// VerifyAnchorProof validates root's S3 anchor binding (see
// fetchAndCheckProof). pubKey is unused for this tier (S3's binding is a
// pure function of the object's own bytes -- no out-of-band signing key is
// involved).
func (c *S3Client) VerifyAnchorProof(ctx context.Context, root EnumeratedRoot, _ interface{}) (AnchorProofResult, error) {
	pf, err := c.fetchAndCheckProof(ctx, root)
	if err != nil {
		return AnchorProofResult{}, fmt.Errorf("s3: verify-anchor-proof: %w", err)
	}
	return AnchorProofResult{OK: pf.ok, Detail: pf.detail, WORMExpired: pf.wormExpired}, nil
}

// AnchorRef fetches and assembles the S3 AnchorRef for root -- the
// bucket/key/version-id plus the content_digest offline binding (the digest,
// under the root's signed hash_alg, of the stored signed-root envelope -- the same
// value pkg/audit/verify's VerifyS3Anchor recomputes), so a counter-example bundle
// can carry a genuinely re-verifiable S3 anchor ref rather than a bare assertion.
func (c *S3Client) AnchorRef(ctx context.Context, root EnumeratedRoot) (*notaryv1.AnchorRef, error) {
	pf, err := c.fetchAndCheckProof(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("s3: anchor-ref: %w", err)
	}
	alg := root.Root.GetHashAlg()
	digest, err := verify.ExpectedS3ContentDigest(alg, root.Envelope)
	if err != nil {
		return nil, fmt.Errorf("s3: anchor-ref: %w", err)
	}
	return &notaryv1.AnchorRef{Anchor: &notaryv1.AnchorRef_S3{S3: &notaryv1.S3Anchor{
		Bucket: c.Bucket, Key: pf.key, VersionId: pf.versionID, DigestAlg: alg, ContentDigest: digest,
	}}}, nil
}

var _ AnchorClient = (*S3Client)(nil)

// maxDeleteMarkerKeys bounds how many delete-marker keys are collected, so a
// bucket with a very large number of markers cannot exhaust memory. The scan
// raises one finding per partition that names the first key and the count,
// written "at least N" when this bound was reached; the finding is raised
// either way, so the bound only limits how exactly the markers are counted.
const maxDeleteMarkerKeys = 1000

// DeleteMarkersInWindow lists the delete markers on roots/<partition>/ root
// objects with notary_ts_to in [fromTS, toTS). In a VERSIONED bucket an
// unversioned DELETE does not remove a root: it adds a delete marker that hides
// it from ListObjectsV2, and Object Lock COMPLIANCE does not block that. The
// enumeration the scan relies on would then simply not see the root. A non-empty
// note means the check could not be made (no ListObjectVersions on the client,
// or the credentials may not call it). The caller reports it as a note; it is
// not a clean result, but it does not by itself fail the scan.
//
// Spec: audit-integrity-spec, "Completeness scan", step 3 (S3 delete markers).
func (c *S3Client) DeleteMarkersInWindow(ctx context.Context, partition int, fromTS, toTS int64) (keys []string, note string, err error) {
	vl, ok := c.Client.(s3VersionLister)
	if !ok {
		return nil, "delete markers were not checked: the S3 client cannot list object versions", nil
	}
	prefix := rootsPrefix(partition)
	marker := prefix + padNotaryTS(fromTS)
	in := &s3.ListObjectVersionsInput{Bucket: &c.Bucket, Prefix: &prefix, KeyMarker: &marker}
	cur := newListCursor("delete-markers", "") // keys repeat across versions, so only the markers are checked
	for {
		out, lerr := vl.ListObjectVersions(ctx, in)
		if lerr != nil {
			var apiErr smithy.APIError
			if errors.As(lerr, &apiErr) {
				switch apiErr.ErrorCode() {
				case "AccessDenied", "NotImplemented", "MethodNotAllowed":
					return nil, fmt.Sprintf("delete markers were not checked: ListObjectVersions was refused (%s); grant s3:ListBucketVersions to check for deleted roots", apiErr.ErrorCode()), nil
				}
			}
			return nil, "", fmt.Errorf("s3: delete-markers: list-object-versions failed: %w", lerr)
		}
		for _, dm := range out.DeleteMarkers {
			if dm.Key == nil {
				return nil, "", errors.New("s3: delete-markers: entry has no key")
			}
			_, ts, perr := parseRootKey(prefix, *dm.Key)
			if perr != nil {
				// A marker on an object that was never named like a root hides
				// no root. (A malformed object that still exists is reported by
				// the listings, not here.)
				continue
			}
			if ts >= toTS {
				return keys, "", nil // keys are listed in order: nothing later is in the window
			}
			if len(keys) < maxDeleteMarkerKeys {
				keys = append(keys, *dm.Key)
			}
		}
		if pageReachesTS(prefix, toTS, out) {
			return keys, "", nil // keys are listed in order: no later page can hold a marker inside the window
		}
		if out.IsTruncated == nil || !*out.IsTruncated {
			return keys, "", nil
		}
		if out.NextKeyMarker == nil {
			return nil, "", errors.New("s3: delete-markers: list reported IsTruncated without a NextKeyMarker; refusing to re-list page 1")
		}
		if err := cur.next(*out.NextKeyMarker + "\x00" + aws.ToString(out.NextVersionIdMarker)); err != nil {
			return nil, "", err
		}
		in.KeyMarker, in.VersionIdMarker = out.NextKeyMarker, out.NextVersionIdMarker
	}
}

// pageReachesTS reports whether the largest root key on a ListObjectVersions
// page (object versions and delete markers alike) has notary_ts_to >= ts.
// Keys are listed in key order across both kinds, so once a page reaches the
// window's end no later page can hold a delete marker inside it; without this
// a healthy bucket (versions, no markers) would be paged through to the end
// of the partition on every scan. A
// key that does not parse is ignored here (it only forgoes the early stop;
// delete-marker keys are validated separately).
func pageReachesTS(prefix string, ts int64, out *s3.ListObjectVersionsOutput) bool {
	reaches := func(key *string) bool {
		if key == nil {
			return false
		}
		_, kts, err := parseRootKey(prefix, *key)
		return err == nil && kts >= ts
	}
	for _, v := range out.Versions {
		if reaches(v.Key) {
			return true
		}
	}
	for _, dm := range out.DeleteMarkers {
		if reaches(dm.Key) {
			return true
		}
	}
	return false
}
