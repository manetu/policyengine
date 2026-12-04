//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// A pin is compared only when its anchor is checked, so a library caller who
// pins a bucket or database must not get a pass from a bundle whose anchor was
// stripped.
func TestPinsRequireTheirAnchor(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)

	t.Run("a pinned bucket fails a bundle with no s3 anchor", func(t *testing.T) {
		res := run(t, n, b, Options{ExpectedS3Bucket: "b"})
		assert.Equal(t, 1, res.ExitCode)
		assert.Equal(t, AnchorFailed, res.S3Result.Status)
	})
	t.Run("a pinned bucket fails an s3 anchor with no content_digest", func(t *testing.T) {
		refs := s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
		refs.Refs[0].GetS3().ContentDigest = nil
		b.AnchorRefs[batch.RootID] = refs
		assert.Equal(t, 1, run(t, n, b, Options{ExpectedS3Bucket: "b"}).ExitCode)
	})
	t.Run("a pinned database fails a bundle with no immudb anchor", func(t *testing.T) {
		res := run(t, n, b, Options{ImmudbPublicKey: &key.PublicKey, ExpectedImmudbDatabase: "notarydb"})
		assert.Equal(t, 1, res.ExitCode)
	})
	t.Run("a pinned database without the immudb key is a usage error", func(t *testing.T) {
		_, err := VerifyBundle(b, ring(t, n), testNow, Options{ExpectedImmudbDatabase: "notarydb"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ImmudbPublicKey")
	})
}

// The fetch command names a location from the unsigned anchor, so it is
// offered only for an anchor whose binding to the signed root was checked.
func TestFetchCommandOnlyForCheckedS3Anchor(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)

	b.AnchorRefs[batch.RootID] = s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	res := run(t, n, b, Options{})
	require.NotNil(t, res.S3Counts)
	assert.Equal(t, 1, res.S3Counts.Consistent)
	assert.Contains(t, res.AnchorCmds, "s3 "+batch.RootID)

	refs := s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	refs.Refs[0].GetS3().ContentDigest = nil // binding cannot be checked: skipped
	b.AnchorRefs[batch.RootID] = refs
	res = run(t, n, b, Options{})
	require.NotNil(t, res.S3Counts)
	assert.Equal(t, 1, res.S3Counts.Skipped)
	assert.NotContains(t, res.AnchorCmds, "s3 "+batch.RootID)
}

// Bundle-supplied strings copied into a report are length-bounded.
func TestHostileStringsAreClipped(t *testing.T) {
	huge := strings.Repeat("A", 1<<16)

	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.Records[0].RecordId = huge
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Less(t, len(res.Records[0].Detail), 1024)

	got := clip(huge)
	assert.True(t, strings.HasSuffix(got, "…"))
	assert.LessOrEqual(t, len(got), maxEchoLen+len("…"))
	assert.Equal(t, "short", clip("short"))

	// a cut never splits a multi-byte rune
	got = clip(strings.Repeat("é", maxEchoLen))
	assert.True(t, utf8.ValidString(got))
}

// A record with no id fails on its own and is not counted as a distinct id,
// nor reported as an unrequested one.
func TestEmptyRecordIDIsNotADistinctID(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.Records[0].RecordId = ""
	b.RequestedIds = []string{"rec-b", "rec-c"}
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, 2, res.DistinctRecords)
	assert.Empty(t, res.Unrequested)
}
