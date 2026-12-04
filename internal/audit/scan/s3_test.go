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
	"io"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// retentionOf converts a policy spelled as {"mode": "relative", "P": "P6M"} or
// {"mode": "retain-all"} into the signed RetentionPolicy.
func retentionOf(policy map[string]interface{}) *notaryv1.RetentionPolicy {
	if policy == nil {
		return nil
	}
	rp := &notaryv1.RetentionPolicy{}
	switch policy["mode"] {
	case "retain-all":
		rp.Mode = notaryv1.RetentionPolicy_RETAIN_ALL
	case "relative":
		rp.Mode = notaryv1.RetentionPolicy_RELATIVE
		rp.Duration, _ = policy["P"].(string)
	}
	return rp
}

// s3Root is a validly signed root listed as id at notary_ts_to ts in
// partition 0, under the given retention policy (nil: none).
func s3Root(t *testing.T, id string, ts int64, policy map[string]interface{}) EnumeratedRoot {
	t.Helper()
	kp := genTestKeyPair(t)
	return kp.signRoot(&notaryv1.SignedRoot{
		RootId: id, RootHash: kp.placeholder(), TreeSize: 1, PartitionCount: 1, NotaryTsTo: ts, NotaryTsFrom: ts, Retention: retentionOf(policy),
	})
}

func TestObjectKeyRoundTrip(t *testing.T) {
	key := objectKey(3, 1700000000123, "root-abc")
	prefix := rootsPrefix(3)
	rootID, ts, err := parseRootKey(prefix, key)
	require.NoError(t, err)
	assert.Equal(t, "root-abc", rootID)
	assert.Equal(t, int64(1700000000123), ts)
}

// The head lives under heads/, outside every roots/ prefix, so no key under
// roots/ is ignored: a stray latest.pb is a malformed root key.
func TestRootKeyRejectsLegacyLatestPointer(t *testing.T) {
	prefix := rootsPrefix(3)
	_, _, err := parseRootKey(prefix, prefix+"latest.pb")
	assert.ErrorIs(t, err, ErrMalformedRootKey)
	assert.Equal(t, "heads/3.pb", headObjectKey(3))
}

func TestParseRootKeyRejectsMalformed(t *testing.T) {
	prefix := rootsPrefix(3)
	for _, suffix := range []string{
		"0000000000000000100-abc", // no .pb
		"0000000000000000100-.pb", // empty root id
		"000000000000000010x-a.pb",
		"+000000000000000100-a.pb",
		"junk.pb",
		"0000000000000000100-a.json", // the old JSON layout is not a root object
	} {
		_, _, err := parseRootKey(prefix, prefix+suffix)
		assert.ErrorIs(t, err, ErrMalformedRootKey, suffix)
	}
}

func TestS3EnumerationFailsOnMalformedKeyInWindow(t *testing.T) {
	api := newFakeS3API()
	until := time.Now().Add(24 * time.Hour)
	body := s3Root(t, "root-a", 100, nil).Envelope
	api.putWORM(objectKey(0, 100, "root-a"), body, until)
	api.putWORM(rootsPrefix(0)+padNotaryTS(150)+"-root-b", body, until) // no .pb
	client := &S3Client{Client: api, Bucket: "test"}

	_, err := enumerateAll(client, context.Background(), 0, 0, 300)
	assert.ErrorIs(t, err, ErrMalformedRootKey)
	_, err = client.FirstRootAtOrAfter(context.Background(), 0, 120)
	assert.ErrorIs(t, err, ErrMalformedRootKey)
	_, err = client.FetchRoot(context.Background(), 0, "root-a")
	assert.ErrorIs(t, err, ErrMalformedRootKey)
}

func TestPadNotaryTSPreservesNumericOrder(t *testing.T) {
	shorter := padNotaryTS(999999999999)
	longer := padNotaryTS(1000000000000)
	assert.Less(t, shorter, longer, "lexicographic order of the padded strings must match numeric order")
}

// fakeS3API is an in-memory s3API, keyed by object key.
type fakeS3API struct {
	objects map[string]fakeS3Object
	// pageSize, when positive, makes ListObjectsV2 return at most that many
	// keys per call with a continuation token, as S3 does.
	pageSize int
}

type fakeS3Object struct {
	body           []byte
	checksumSHA256 string
	lockMode       types.ObjectLockMode
	retainUntil    *time.Time
	legalHold      types.ObjectLockLegalHoldStatus
	versionID      string
}

func newFakeS3API() *fakeS3API { return &fakeS3API{objects: map[string]fakeS3Object{}} }

func (f *fakeS3API) putWORM(key string, body []byte, retainUntil time.Time) {
	sum := sha256.Sum256(body)
	f.objects[key] = fakeS3Object{
		body:           body,
		checksumSHA256: base64.StdEncoding.EncodeToString(sum[:]),
		lockMode:       types.ObjectLockModeCompliance,
		retainUntil:    &retainUntil,
		versionID:      "v1",
	}
}

func (f *fakeS3API) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	obj, ok := f.objects[*in.Key]
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	if in.VersionId != nil && *in.VersionId != obj.versionID {
		return nil, &smithy.GenericAPIError{Code: "NoSuchVersion", Message: "no such version"}
	}
	out := &s3.GetObjectOutput{
		Body:                      io.NopCloser(bytes.NewReader(obj.body)),
		ObjectLockMode:            obj.lockMode,
		ObjectLockRetainUntilDate: obj.retainUntil,
		ObjectLockLegalHoldStatus: obj.legalHold,
	}
	if obj.versionID != "" {
		out.VersionId = aws.String(obj.versionID)
	}
	if in.ChecksumMode == types.ChecksumModeEnabled && obj.checksumSHA256 != "" {
		out.ChecksumSHA256 = aws.String(obj.checksumSHA256)
	}
	return out, nil
}

func (f *fakeS3API) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	var keys []string
	for k := range f.objects {
		keys = append(keys, k)
	}
	// simple insertion-order-independent sort (keys are fixed-width padded,
	// so lexicographic sort matches numeric notary_ts order)
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	var contents []types.Object
	for _, k := range keys {
		if in.Prefix != nil && len(*in.Prefix) > 0 && !hasPrefix(k, *in.Prefix) {
			continue
		}
		if in.StartAfter != nil && k <= *in.StartAfter {
			continue
		}
		if in.ContinuationToken != nil && k <= *in.ContinuationToken {
			continue
		}
		kk := k
		contents = append(contents, types.Object{Key: &kk})
	}
	if f.pageSize > 0 && len(contents) > f.pageSize {
		contents = contents[:f.pageSize]
		trueVal := true
		return &s3.ListObjectsV2Output{Contents: contents, IsTruncated: &trueVal, NextContinuationToken: contents[len(contents)-1].Key}, nil
	}
	falseVal := false
	return &s3.ListObjectsV2Output{Contents: contents, IsTruncated: &falseVal}, nil
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

func TestS3EnumerateRootsInWindow(t *testing.T) {
	api := newFakeS3API()
	until := time.Now().Add(24 * time.Hour)
	api.putWORM(objectKey(0, 100, "root-a"), s3Root(t, "root-a", 100, nil).Envelope, until)
	api.putWORM(objectKey(0, 200, "root-b"), s3Root(t, "root-b", 200, nil).Envelope, until)
	// A root outside the requested window must not be returned.
	api.putWORM(objectKey(0, 999, "root-c"), s3Root(t, "root-c", 999, nil).Envelope, until)

	client := &S3Client{Client: api, Bucket: "test"}
	roots, err := enumerateAll(client, context.Background(), 0, 0, 300)
	require.NoError(t, err)
	require.Len(t, roots, 2)
	assert.Equal(t, "root-a", roots[0].RootID)
	assert.Equal(t, "root-b", roots[1].RootID)
	assert.Equal(t, int64(100), roots[0].Root.GetNotaryTsTo(), "the envelope is decoded")
	assert.Equal(t, "root-a", roots[0].Root.GetRootId())
}

// A stored object that is not a serialized envelope, and one that is an
// envelope holding something else, both decode to an empty root: enumeration
// goes on and the scan reports each as a root-signature finding.
func TestS3EnumerationOfUndecodableAndForeignObjects(t *testing.T) {
	until := time.Now().Add(24 * time.Hour)
	kp := genTestKeyPair(t)
	api := newFakeS3API()
	api.putWORM(objectKey(0, 100, "root-a"), []byte{0xff, 0xff, 0xff}, until)
	client := &S3Client{Client: api, Bucket: "test"}
	garbage, err := enumerateAll(client, context.Background(), 0, 0, 300)
	require.NoError(t, err)
	require.Len(t, garbage, 1)
	assert.NotEmpty(t, rootSignatureDetail(garbage[0], kp.ring), "bytes that are not an envelope are not a root")

	api = newFakeS3API()
	head := kp.signedHead(0, AnchorPointer{RootID: "x", ToSeq: 1, NotaryTsTo: 5})
	api.putWORM(objectKey(0, 100, "root-a"), head.Envelope, until) // a head where a root belongs
	client = &S3Client{Client: api, Bucket: "test"}
	roots, err := enumerateAll(client, context.Background(), 0, 0, 300)
	require.NoError(t, err)
	require.Len(t, roots, 1)
	assert.NotEmpty(t, rootSignatureDetail(roots[0], kp.ring), "a head is not a root")
}

func TestS3AnchorHeadRoundTrip(t *testing.T) {
	kp := genTestKeyPair(t)
	api := newFakeS3API()
	rootHash := kp.digest([]byte("tip"))
	body := kp.signedHead(0, AnchorPointer{RootID: "root-z", RootHash: rootHash, ToSeq: 42, NotaryTsTo: 99999, HeadTs: 100500}).Envelope
	api.putWORM(headObjectKey(0), body, time.Now().Add(24*time.Hour))

	client := &S3Client{Client: api, Bucket: "test"}
	head, err := client.AnchorHead(context.Background(), 0)
	require.NoError(t, err)
	require.NotNil(t, head)
	assert.Equal(t, "root-z", head.RootID)
	assert.Equal(t, int64(42), head.ToSeq)
	assert.Equal(t, int64(99999), head.NotaryTsTo)
	assert.Equal(t, int64(100500), head.HeadTs)
	assert.Equal(t, rootHash, head.RootHash)
	assert.Equal(t, body, head.Envelope, "the stored envelope is carried through verbatim")
	_, verr := verify.VerifyEnvelope(kp.ring, head.Envelope, verify.HeadPayloadType)
	assert.NoError(t, verr)
}

func TestS3AnchorHeadRejectsMalformed(t *testing.T) {
	for name, body := range malformedHeadBodies(t) {
		t.Run(name, func(t *testing.T) {
			api := newFakeS3API()
			api.putWORM(headObjectKey(0), []byte(body), time.Now().Add(24*time.Hour))
			client := &S3Client{Client: api, Bucket: "test"}
			head, err := client.AnchorHead(context.Background(), 0)
			require.Error(t, err)
			assert.Nil(t, head)
			// Content-level invalidity is a typed error the scan reports as a
			// finding; it is not an infrastructure failure.
			var malformed *MalformedHeadError
			require.ErrorAs(t, err, &malformed)
			assert.Equal(t, 0, malformed.Partition)
		})
	}
}

func TestS3AnchorHeadNilWhenNeverAnchored(t *testing.T) {
	client := &S3Client{Client: newFakeS3API(), Bucket: "test"}
	head, err := client.AnchorHead(context.Background(), 5)
	require.NoError(t, err)
	assert.Nil(t, head)
}

func TestS3VerifyAnchorProofChecksumMismatchFails(t *testing.T) {
	api := newFakeS3API()
	until := time.Now().Add(24 * time.Hour)
	root := s3Root(t, "root-a", 100, map[string]interface{}{"mode": "retain-all"})
	key := objectKey(0, 100, "root-a")
	api.objects[key] = fakeS3Object{body: root.Envelope, checksumSHA256: "bm90LXRoZS1yZWFsLXN1bQ==", lockMode: types.ObjectLockModeCompliance, retainUntil: &until, versionID: "v1"}

	client := &S3Client{Client: api, Bucket: "test"}
	result, err := client.VerifyAnchorProof(context.Background(), root, nil)
	require.NoError(t, err)
	assert.False(t, result.OK)
	assert.Contains(t, result.Detail, "ChecksumSHA256")
}

func TestS3VerifyAnchorProofExpiredRetentionFails(t *testing.T) {
	api := newFakeS3API()
	expired := time.Now().Add(-24 * time.Hour)
	root := s3Root(t, "root-a", 100, map[string]interface{}{"mode": "relative", "P": "P6M"})
	api.putWORM(objectKey(0, 100, "root-a"), root.Envelope, expired)

	client := &S3Client{Client: api, Bucket: "test"}
	result, err := client.VerifyAnchorProof(context.Background(), root, nil)
	require.NoError(t, err)
	assert.False(t, result.OK, "an object whose object-lock has already expired must not read as WORM-protected")
	assert.True(t, result.WORMExpired, "an otherwise-valid COMPLIANCE object past retain-until is flagged as expired, not as a binding failure")
}

func TestS3VerifyAnchorProofNoLockIsNotWORMExpired(t *testing.T) {
	api := newFakeS3API()
	root := s3Root(t, "root-a", 100, map[string]interface{}{"mode": "relative", "P": "P6M"})
	api.putWORM(objectKey(0, 100, "root-a"), root.Envelope, time.Now().Add(time.Hour))
	o := api.objects[objectKey(0, 100, "root-a")]
	o.lockMode, o.retainUntil = "", nil
	api.objects[objectKey(0, 100, "root-a")] = o

	client := &S3Client{Client: api, Bucket: "test"}
	result, err := client.VerifyAnchorProof(context.Background(), root, nil)
	require.NoError(t, err)
	assert.False(t, result.OK)
	assert.False(t, result.WORMExpired, "a never-locked object stays a finding")
}

// The object-lock retain-until date is judged against the verifier's trusted
// clock (S3Client.Now), not the local wall clock, so a --trusted-now replay
// reaches the same WORM verdict as the retention-floor step.
func TestS3VerifyAnchorProofRetainUntilUsesTrustedClock(t *testing.T) {
	root := s3Root(t, "root-a", 100, map[string]interface{}{"mode": "relative", "P": "P6M"})
	key := objectKey(0, 100, "root-a")
	retainUntil := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name   string
		now    time.Time
		wantOK bool
	}{
		{"trusted clock before retain-until", retainUntil.Add(-time.Hour), true},
		{"trusted clock after retain-until", retainUntil.Add(time.Hour), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeS3API()
			api.putWORM(key, root.Envelope, retainUntil)
			client := &S3Client{Client: api, Bucket: "test", Now: func() time.Time { return tc.now }}
			result, err := client.VerifyAnchorProof(context.Background(), root, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.wantOK, result.OK, result.Detail)
		})
	}
}

func TestS3FetchRootFindsByRootIDAndMissingIsNil(t *testing.T) {
	api := newFakeS3API()
	body := s3Root(t, "root-a", 100, nil).Envelope
	api.putWORM(objectKey(0, 100, "root-a"), body, time.Now().Add(time.Hour))
	client := &S3Client{Client: api, Bucket: "test"}

	r, err := client.FetchRoot(context.Background(), 0, "root-a")
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, "root-a", r.RootID)

	r, err = client.FetchRoot(context.Background(), 0, "root-zzz")
	require.NoError(t, err)
	assert.Nil(t, r)
}

func TestS3FetchRootAmbiguousAndKeyTS(t *testing.T) {
	api := newFakeS3API()
	body := s3Root(t, "root-a", 100, nil).Envelope
	api.putWORM(objectKey(0, 100, "root-a"), body, time.Now().Add(time.Hour))
	client := &S3Client{Client: api, Bucket: "test"}
	r, err := client.FetchRoot(context.Background(), 0, "root-a")
	require.NoError(t, err)
	assert.True(t, r.HasKeyTS)
	assert.Equal(t, int64(100), r.KeyTS)

	api.putWORM(objectKey(0, 50, "root-a"), body, time.Now().Add(time.Hour))
	r, err = client.FetchRoot(context.Background(), 0, "root-a")
	require.ErrorIs(t, err, ErrAmbiguousRoot)
	assert.Nil(t, r)
}

// putProofRoot stores a root's envelope at its object key and returns the key,
// the root and the stored bytes.
func putProofRoot(t *testing.T, api *fakeS3API, policy map[string]interface{}) (string, EnumeratedRoot, []byte) {
	t.Helper()
	r := s3Root(t, "root-a", 100, policy)
	key := objectKey(0, 100, "root-a")
	api.putWORM(key, r.Envelope, time.Now().Add(24*time.Hour))
	r.VersionID = "v1"
	return key, r, r.Envelope
}

func TestS3VerifyAnchorProofHappyPath(t *testing.T) {
	api := newFakeS3API()
	_, root, _ := putProofRoot(t, api, map[string]interface{}{"mode": "relative", "P": "P6M"})
	client := &S3Client{Client: api, Bucket: "test"}
	result, err := client.VerifyAnchorProof(context.Background(), root, nil)
	require.NoError(t, err)
	assert.True(t, result.OK, result.Detail)
}

func TestS3VerifyAnchorProofBytesMustBeTheEnvelopeBeingVerified(t *testing.T) {
	api := newFakeS3API()
	key, root, _ := putProofRoot(t, api, map[string]interface{}{"mode": "relative", "P": "P6M"})
	// A different, perfectly checksummed and locked, validly signed root at the
	// same key.
	other := s3Root(t, "root-other", 100, nil).Envelope
	api.putWORM(key, other, time.Now().Add(24*time.Hour))

	client := &S3Client{Client: api, Bucket: "test"}
	result, err := client.VerifyAnchorProof(context.Background(), root, nil)
	require.NoError(t, err)
	assert.False(t, result.OK)
	assert.Contains(t, result.Detail, "not the signed root envelope")

	api.putWORM(key, []byte("not an envelope"), time.Now().Add(24*time.Hour))
	result, err = client.VerifyAnchorProof(context.Background(), root, nil)
	require.NoError(t, err)
	assert.False(t, result.OK)
}

func TestS3VerifyAnchorProofPinsInspectedVersion(t *testing.T) {
	api := newFakeS3API()
	key, root, body := putProofRoot(t, api, map[string]interface{}{"mode": "relative", "P": "P6M"})
	// A newer version is layered over the key; the inspected v1 is gone from
	// the fake, as if only the latest is addressable. A pinned fetch must not
	// silently read the newer object.
	obj := api.objects[key]
	obj.versionID = "v2"
	obj.body = body
	api.objects[key] = obj

	client := &S3Client{Client: api, Bucket: "test"}
	_, err := client.VerifyAnchorProof(context.Background(), root, nil)
	require.Error(t, err, "the pinned version no longer exists; must not fall back to the latest")
}

func TestS3FetchCarriesVersionID(t *testing.T) {
	api := newFakeS3API()
	putProofRoot(t, api, map[string]interface{}{"mode": "retain-all"})
	client := &S3Client{Client: api, Bucket: "test"}
	r, err := client.FetchRoot(context.Background(), 0, "root-a")
	require.NoError(t, err)
	assert.Equal(t, "v1", r.VersionID)
	roots, err := enumerateAll(client, context.Background(), 0, 0, 1000)
	require.NoError(t, err)
	require.Len(t, roots, 1)
	assert.Equal(t, "v1", roots[0].VersionID)
}

func TestS3VerifyAnchorProofRetainAllAcceptsComplianceOrLegalHold(t *testing.T) {
	policy := map[string]interface{}{"mode": "retain-all"}
	cases := map[string]struct {
		mutate func(o *fakeS3Object)
		want   bool
	}{
		"compliance with future retain-until": {func(o *fakeS3Object) {}, true},
		"legal hold only": {func(o *fakeS3Object) {
			o.lockMode, o.retainUntil, o.legalHold = "", nil, types.ObjectLockLegalHoldStatusOn
		}, true},
		"expired compliance, no hold": {func(o *fakeS3Object) {
			past := time.Now().Add(-time.Hour)
			o.retainUntil = &past
		}, false},
		"governance mode, no hold": {func(o *fakeS3Object) {
			o.lockMode = types.ObjectLockModeGovernance
		}, false},
		"no lock at all": {func(o *fakeS3Object) {
			o.lockMode, o.retainUntil = "", nil
		}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			api := newFakeS3API()
			key, root, _ := putProofRoot(t, api, policy)
			obj := api.objects[key]
			tc.mutate(&obj)
			api.objects[key] = obj
			client := &S3Client{Client: api, Bucket: "test"}
			result, err := client.VerifyAnchorProof(context.Background(), root, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, result.OK, result.Detail)
		})
	}
}

func TestNewS3ClientUsesSessionToken(t *testing.T) {
	for _, tok := range []string{"", "tok-123"} {
		c, err := NewS3Client(S3Config{Bucket: "b", Region: "us-east-1", AccessKeyID: "AK", SecretAccessKey: "SK", SessionToken: tok})
		require.NoError(t, err)
		creds, err := c.Client.(*s3.Client).Options().Credentials.Retrieve(context.Background())
		require.NoError(t, err)
		require.Equal(t, "AK", creds.AccessKeyID)
		require.Equal(t, tok, creds.SessionToken)
	}
}

// versionedFakeS3 adds ListObjectVersions to the S3 fake. Versions and delete
// markers are listed together in key order, pageSize entries per page (all in
// one page when zero), with real IsTruncated/NextKeyMarker pagination;
// pageKeys records the largest key of each page served.
type versionedFakeS3 struct {
	*fakeS3API
	markers  []string // delete-marker keys
	versions []string // object-version keys
	pageSize int
	err      error
	pages    int
}

func (v *versionedFakeS3) ListObjectVersions(_ context.Context, in *s3.ListObjectVersionsInput, _ ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error) {
	if v.err != nil {
		return nil, v.err
	}
	v.pages++
	type entry struct {
		key      string
		isMarker bool
	}
	var all []entry
	for _, k := range v.markers {
		all = append(all, entry{k, true})
	}
	for _, k := range v.versions {
		all = append(all, entry{k, false})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].key < all[j].key })
	var page []entry
	for _, e := range all {
		if in.KeyMarker != nil && e.key <= *in.KeyMarker {
			continue
		}
		page = append(page, e)
	}
	truncated := false
	if v.pageSize > 0 && len(page) > v.pageSize {
		page, truncated = page[:v.pageSize], true
	}
	out := &s3.ListObjectVersionsOutput{IsTruncated: &truncated}
	for _, e := range page {
		k := e.key
		if e.isMarker {
			out.DeleteMarkers = append(out.DeleteMarkers, types.DeleteMarkerEntry{Key: &k})
		} else {
			out.Versions = append(out.Versions, types.ObjectVersion{Key: &k})
		}
	}
	if truncated {
		last := page[len(page)-1].key
		out.NextKeyMarker = &last
	}
	return out, nil
}

func TestS3DeleteMarkersInWindow(t *testing.T) {
	in := objectKey(0, 150, "root-b")
	before := objectKey(0, 50, "root-a")
	after := objectKey(0, 999, "root-c")
	c := &S3Client{Client: &versionedFakeS3{fakeS3API: newFakeS3API(), markers: []string{before, in, after}}, Bucket: "b"}

	keys, note, err := c.DeleteMarkersInWindow(context.Background(), 0, 100, 200)
	require.NoError(t, err)
	assert.Empty(t, note)
	assert.Equal(t, []string{in}, keys, "only a marker inside [from, to) counts")

	keys, _, err = c.DeleteMarkersInWindow(context.Background(), 0, 300, 400)
	require.NoError(t, err)
	assert.Empty(t, keys)
}

// A delete marker on an object that is not named like a root hides no root: it
// is skipped, not an error that would end the scan.
func TestS3DeleteMarkersIgnoreNonRootKeys(t *testing.T) {
	in := objectKey(0, 150, "root-b")
	stray := rootsPrefix(0) + padNotaryTS(160) + "-root-x" // no .pb
	c := &S3Client{Client: &versionedFakeS3{fakeS3API: newFakeS3API(), markers: []string{in, stray}}, Bucket: "b"}

	keys, note, err := c.DeleteMarkersInWindow(context.Background(), 0, 100, 200)
	require.NoError(t, err)
	assert.Empty(t, note)
	assert.Equal(t, []string{in}, keys)
}

func TestS3DeleteMarkersUnsupportedOrDeniedIsANoteNotClean(t *testing.T) {
	// A client without ListObjectVersions.
	c := &S3Client{Client: newFakeS3API(), Bucket: "b"}
	keys, note, err := c.DeleteMarkersInWindow(context.Background(), 0, 0, 10)
	require.NoError(t, err)
	assert.Empty(t, keys)
	assert.Contains(t, note, "not checked")

	// Credentials that may not list versions.
	denied := &smithy.GenericAPIError{Code: "AccessDenied", Message: "no"}
	c = &S3Client{Client: &versionedFakeS3{fakeS3API: newFakeS3API(), err: denied}, Bucket: "b"}
	_, note, err = c.DeleteMarkersInWindow(context.Background(), 0, 0, 10)
	require.NoError(t, err)
	assert.Contains(t, note, "s3:ListBucketVersions")

	// Any other failure is an error, never a pass.
	c = &S3Client{Client: &versionedFakeS3{fakeS3API: newFakeS3API(), err: errors.New("boom")}, Bucket: "b"}
	_, _, err = c.DeleteMarkersInWindow(context.Background(), 0, 0, 10)
	require.Error(t, err)
}

// markerAnchor lets the scan see delete markers over the usual fake anchor.
type markerAnchor struct {
	*fakeAnchorClient
	keys []string
	note string
}

func (m *markerAnchor) DeleteMarkersInWindow(context.Context, int, int64, int64) ([]string, string, error) {
	return m.keys, m.note, nil
}

func TestScanDeleteMarkerIsAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	res, err := Scan(context.Background(), tamperCfg(kp, &markerAnchor{fakeAnchorClient: anchor, keys: []string{"roots/0/x"}}, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.NotEmpty(t, findingsOfKind(res, "anchor-delete-marker"))
}

func TestScanDeleteMarkerCheckSkippedIsANote(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	res, err := Scan(context.Background(), tamperCfg(kp, &markerAnchor{fakeAnchorClient: anchor, note: "delete markers were not checked: x"}, ns))
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	require.NotEmpty(t, res.Notes)
	assert.Contains(t, res.Notes[0], "not checked")
}

var wormExpiredProof = AnchorProofResult{OK: false, WORMExpired: true, Detail: "s3 object is not under active WORM protection"}

func scanWithExpiredWORM(t *testing.T, policy map[string]interface{}, nowMs int64) Result {
	kp, anchor, ns := setupClean(t)
	if policy != nil {
		withRootRetention(t, kp, anchor, 0, policy)
	}
	anchor.proofOverride = map[string]AnchorProofResult{"root-0": wormExpiredProof}
	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		TrustedNowMs: nowMs,
		MaxHeadAge:   NoHeadAgeLimit,
	})
	require.NoError(t, err)
	return result
}

func TestScanExpiredWORMPastRetentionFloorIsNoteNotFinding(t *testing.T) {
	result := scanWithExpiredWORM(t, map[string]interface{}{"mode": "relative", "P": "P1D"}, 10_000_000_000)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.Empty(t, result.Findings)
	assert.Contains(t, result.Notes, "partition 0: root \"root-0\": WORM expired; provider-unprotected (object-lock retain-until and retention floor have passed)")
}

func TestScanExpiredWORMFloorNotReachedIsFinding(t *testing.T) {
	result := scanWithExpiredWORM(t, map[string]interface{}{"mode": "relative", "P": "P1D"}, 2000)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, findingsOfKind(result, "anchor-proof"), 1)
}

func TestScanExpiredWORMRetainAllIsFinding(t *testing.T) {
	result := scanWithExpiredWORM(t, nil, 10_000_000_000) // helper default: retain-all
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, findingsOfKind(result, "anchor-proof"), 1)
}

func TestScanS3LeadingEdgePredecessorExpiredWORMPastFloorIsNote(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	withRootRetention(t, kp, anchor, 0, map[string]interface{}{"mode": "relative", "P": "P1D"})
	anchor.extraRoots["root-0"] = anchor.windows[0][0]
	anchor.windows[0] = anchor.windows[0][1:]
	anchor.proofOverride = map[string]AnchorProofResult{"root-0": wormExpiredProof}
	cfg := leadingEdgeCfg(kp, anchor, ns, 1500)
	cfg.TrustedNowMs = 10_000_000_000
	result, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Empty(t, findingsOfKind(result, "anchor-proof"))
}

func TestS3DeleteMarkersPaginateAcrossPages(t *testing.T) {
	in1, in2 := objectKey(0, 120, "a"), objectKey(0, 180, "b")
	fake := &versionedFakeS3{
		fakeS3API: newFakeS3API(), pageSize: 1,
		markers:  []string{in1, in2},
		versions: []string{objectKey(0, 110, "v1"), objectKey(0, 130, "v2"), objectKey(0, 150, "v3")},
	}
	c := &S3Client{Client: fake, Bucket: "b"}
	keys, note, err := c.DeleteMarkersInWindow(context.Background(), 0, 100, 200)
	require.NoError(t, err)
	assert.Empty(t, note)
	assert.Equal(t, []string{in1, in2}, keys, "markers on every page are found")
	assert.Equal(t, 5, fake.pages, "all five keys are in the window, one per page")
}

// A healthy bucket has versions but no markers: the listing must stop at the
// first page that reaches the window's end instead of paging to the end of
// the partition.
func TestS3DeleteMarkersStopEarlyOnVersionKeyPastWindow(t *testing.T) {
	var versions []string
	for ts := int64(100); ts <= 1000; ts += 100 {
		versions = append(versions, objectKey(0, ts, fmt.Sprintf("v%d", ts)))
	}
	// Window [100, 350): keys 100..300 are in it, 400 is past it.
	fake := &versionedFakeS3{fakeS3API: newFakeS3API(), versions: versions, pageSize: 2}
	c := &S3Client{Client: fake, Bucket: "b"}
	keys, _, err := c.DeleteMarkersInWindow(context.Background(), 0, 100, 350)
	require.NoError(t, err)
	assert.Empty(t, keys)
	// Pages: [100,200] [300,400]: the second page reaches 400 >= 350.
	assert.Equal(t, 2, fake.pages, "must not page through the rest of the partition")
}

func TestS3DeleteMarkersStopEarlyOnDeleteMarkerPastWindow(t *testing.T) {
	fake := &versionedFakeS3{
		fakeS3API: newFakeS3API(), pageSize: 1,
		markers:  []string{objectKey(0, 500, "late"), objectKey(0, 600, "later")},
		versions: []string{objectKey(0, 150, "v")},
	}
	c := &S3Client{Client: fake, Bucket: "b"}
	keys, _, err := c.DeleteMarkersInWindow(context.Background(), 0, 100, 200)
	require.NoError(t, err)
	assert.Empty(t, keys)
	assert.Equal(t, 2, fake.pages)
}

// The S3 anchor ref binds the stored envelope under the root's signed hash_alg,
// and the offline verifier's S3 check agrees with it, for either algorithm.
func TestS3AnchorRefContentDigestFollowsTheRootsHashAlg(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp := genTestKeyPairAlg(t, alg)
			root := rootAs("root-a", buildSignedRoot(t, kp, kp.placeholder(), 0, 1, 1, 0, 0, 100, "", nil))
			api := newFakeS3API()
			api.putWORM(objectKey(0, 100, "root-a"), root.Envelope, time.Now().Add(24*time.Hour))
			root.VersionID = "v1"

			client := &S3Client{Client: api, Bucket: "test"}
			ref, err := client.AnchorRef(context.Background(), root)
			require.NoError(t, err)
			s3a := ref.GetS3()
			require.NotNil(t, s3a)
			assert.Equal(t, "test", s3a.GetBucket())
			assert.Equal(t, objectKey(0, 100, "root-a"), s3a.GetKey())
			assert.Equal(t, "v1", s3a.GetVersionId())
			assert.Equal(t, alg, s3a.GetDigestAlg())
			want, err := verify.ExpectedS3ContentDigest(alg, root.Envelope)
			require.NoError(t, err)
			assert.Equal(t, want, s3a.GetContentDigest())

			ve, err := verify.VerifyEnvelope(kp.ring, root.Envelope, verify.RootPayloadType)
			require.NoError(t, err)
			res := verify.VerifyS3Anchor(s3a, true, ve, "test")
			assert.Equal(t, verify.AnchorConsistent, res.Status, res.Detail)
		})
	}
}

// The scan runs end to end over a real S3Client: root and head objects are the
// verbatim envelopes (.pb), for either hash algorithm.
func TestScanOverS3ClientIsCleanForBothHashAlgorithms(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp, fake, ns := setupCleanAlg(t, alg)
			api := newFakeS3API()
			until := time.Now().Add(24 * time.Hour)
			for _, r := range fake.windows[0] {
				api.putWORM(objectKey(0, r.Root.GetNotaryTsTo(), r.RootID), r.Envelope, until)
			}
			head := kp.signedHead(0, AnchorPointer{RootID: "root-1", RootHash: fake.windows[0][1].Root.GetRootHash(), ToSeq: 4, NotaryTsTo: 2000})
			api.putWORM(headObjectKey(0), head.Envelope, until)

			res, err := Scan(context.Background(), Config{
				Partitions: []int{0}, FromTS: 0, ToTS: 10000,
				Anchor: &S3Client{Client: api, Bucket: "test"}, Notary: ns.client(), NotaryPubKey: kp.ring,
				TrustedNowMs: 2000, MaxHeadAge: NoHeadAgeLimit,
			})
			require.NoError(t, err)
			assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
			assert.Equal(t, 2, res.RootsWalked)
			assert.Equal(t, 5, res.LeavesCensused)
		})
	}
}

// Enumeration follows continuation tokens across pages and returns every
// in-window root once, in order.
func TestS3EnumerateRootsInWindowPaginates(t *testing.T) {
	api := newFakeS3API()
	api.pageSize = 2
	until := time.Now().Add(24 * time.Hour)
	var want []string
	for i := int64(1); i <= 7; i++ {
		id := fmt.Sprintf("root-%d", i)
		api.putWORM(objectKey(0, i*100, id), s3Root(t, id, i*100, nil).Envelope, until)
		want = append(want, id)
	}

	client := &S3Client{Client: api, Bucket: "test"}
	roots, err := enumerateAll(client, context.Background(), 0, 0, 10_000)
	require.NoError(t, err)
	var got []string
	for _, r := range roots {
		got = append(got, r.RootID)
	}
	assert.Equal(t, want, got)

	// FetchRoot and FirstRootAtOrAfter page through the same listing.
	r, err := client.FetchRoot(context.Background(), 0, "root-7")
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, "root-7", r.RootID)
	first, err := client.FirstRootAtOrAfter(context.Background(), 0, 450)
	require.NoError(t, err)
	require.NotNil(t, first)
	assert.Equal(t, "root-5", first.RootID)
}

// The window is [from, to): a root at exactly from is included, one at exactly
// to is not, whether or not the boundary falls on a page edge.
func TestS3EnumerateRootsInWindowBoundaries(t *testing.T) {
	for _, pageSize := range []int{0, 1, 2} {
		api := newFakeS3API()
		api.pageSize = pageSize
		until := time.Now().Add(24 * time.Hour)
		for _, c := range []struct {
			id string
			ts int64
		}{{"before", 99}, {"at-from", 100}, {"inside", 150}, {"at-to", 200}, {"after", 201}} {
			api.putWORM(objectKey(0, c.ts, c.id), s3Root(t, c.id, c.ts, nil).Envelope, until)
		}
		client := &S3Client{Client: api, Bucket: "test"}
		roots, err := enumerateAll(client, context.Background(), 0, 100, 200)
		require.NoError(t, err, "pageSize %d", pageSize)
		var got []string
		for _, r := range roots {
			got = append(got, r.RootID)
		}
		assert.Equal(t, []string{"at-from", "inside"}, got, "pageSize %d", pageSize)
	}
}

// A listing that claims to be truncated without saying how to continue must
// fail rather than re-list the first page.
func TestS3EnumerateRootsInWindowTruncatedWithoutTokenFails(t *testing.T) {
	until := time.Now().Add(24 * time.Hour)
	inner := newFakeS3API()
	inner.putWORM(objectKey(0, 100, "root-a"), s3Root(t, "root-a", 100, nil).Envelope, until)
	client := &S3Client{Client: &truncatedNoTokenAPI{fakeS3API: inner}, Bucket: "test"}
	_, err := enumerateAll(client, context.Background(), 0, 0, 1000)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NextContinuationToken")
}

type truncatedNoTokenAPI struct{ *fakeS3API }

func (f *truncatedNoTokenAPI) ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, o ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	out, err := f.fakeS3API.ListObjectsV2(ctx, in, o...)
	if out != nil {
		out.IsTruncated = aws.Bool(true)
	}
	return out, err
}

// stuckListingAPI is an endpoint that never advances: every ListObjectsV2 call
// returns the same page and the same continuation token, forever.
type stuckListingAPI struct {
	*fakeS3API
	keys  []string // the page returned each time; empty for an empty page
	calls int
}

func (f *stuckListingAPI) ListObjectsV2(_ context.Context, _ *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	f.calls++
	if f.calls > 50 {
		return nil, errors.New("test guard: the client kept paging a listing that does not advance")
	}
	out := &s3.ListObjectsV2Output{IsTruncated: aws.Bool(true), NextContinuationToken: aws.String("same-token")}
	for _, k := range f.keys {
		out.Contents = append(out.Contents, types.Object{Key: aws.String(k)})
	}
	return out, nil
}

// A hostile or broken S3-compatible endpoint must end each listing with an
// error, not make the scan loop or accumulate without bound.
func TestS3ListingsRefuseAServerThatDoesNotAdvance(t *testing.T) {
	page := []string{objectKey(0, 100, "root-a"), objectKey(0, 200, "root-b")}
	ctx := context.Background()
	operations := map[string]func(c *S3Client) error{
		"fetch-root": func(c *S3Client) error { _, err := c.FetchRoot(ctx, 0, "no-such-root"); return err },
		"enumerate-roots-in-window": func(c *S3Client) error {
			_, err := enumerateAll(c, ctx, 0, 0, 1_000_000)
			return err
		},
		"first-root-at-or-after": func(c *S3Client) error { _, err := c.FirstRootAtOrAfter(ctx, 0, 1_000_000); return err },
	}
	cases := map[string][]string{
		"the same page and token again": page,
		"empty pages with one token":    nil,
	}
	for op, run := range operations {
		for name, keys := range cases {
			t.Run(op+"/"+name, func(t *testing.T) {
				inner := newFakeS3API()
				until := time.Now().Add(24 * time.Hour)
				for i, k := range page { // listed objects exist, as enumeration fetches them lazily
					id := []string{"root-a", "root-b"}[i]
					inner.putWORM(k, s3Root(t, id, int64(100*(i+1)), nil).Envelope, until)
				}
				api := &stuckListingAPI{fakeS3API: inner, keys: keys}
				err := run(&S3Client{Client: api, Bucket: "test"})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "refusing to continue")
				assert.LessOrEqual(t, api.calls, 3, "the listing is abandoned at the first repeat")
			})
		}
	}
}

// Two keys for one root id are ambiguous whatever else is listed, so the lookup
// stops there instead of paging through the rest of the partition.
func TestS3FetchRootStopsPagingOnceAmbiguous(t *testing.T) {
	until := time.Now().Add(24 * time.Hour)
	api := newFakeS3API()
	api.pageSize = 1
	r := s3Root(t, "dup", 100, nil)
	api.putWORM(objectKey(0, 100, "dup"), r.Envelope, until)
	api.putWORM(objectKey(0, 200, "dup"), r.Envelope, until)
	for i := 3; i < 40; i++ {
		api.putWORM(objectKey(0, int64(100*i), fmt.Sprintf("other-%d", i)), r.Envelope, until)
	}
	counting := &countingListAPI{fakeS3API: api}
	_, err := (&S3Client{Client: counting, Bucket: "test"}).FetchRoot(context.Background(), 0, "dup")
	require.ErrorIs(t, err, ErrAmbiguousRoot)
	assert.LessOrEqual(t, counting.lists, 2, "paging stops at the second matching key")
}

type countingListAPI struct {
	*fakeS3API
	lists int
}

func (f *countingListAPI) ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, o ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	f.lists++
	return f.fakeS3API.ListObjectsV2(ctx, in, o...)
}

// stuckVersionsAPI answers every ListObjectVersions call with the same marker.
type stuckVersionsAPI struct {
	*fakeS3API
	calls int
}

func (f *stuckVersionsAPI) ListObjectVersions(_ context.Context, _ *s3.ListObjectVersionsInput, _ ...func(*s3.Options)) (*s3.ListObjectVersionsOutput, error) {
	f.calls++
	if f.calls > 50 {
		return nil, errors.New("test guard: the client kept paging a listing that does not advance")
	}
	return &s3.ListObjectVersionsOutput{IsTruncated: aws.Bool(true), NextKeyMarker: aws.String("m"), NextVersionIdMarker: aws.String("v")}, nil
}

func TestS3DeleteMarkerListingRefusesAServerThatDoesNotAdvance(t *testing.T) {
	api := &stuckVersionsAPI{fakeS3API: newFakeS3API()}
	_, _, err := (&S3Client{Client: api, Bucket: "test"}).DeleteMarkersInWindow(context.Background(), 0, 0, 1_000_000)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to continue")
	assert.LessOrEqual(t, api.calls, 3)
}
