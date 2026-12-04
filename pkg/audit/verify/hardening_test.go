//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Anchor options that are not "no limit" must not silently turn the freshness
// check off, and the immudb key must be the kind of key immudb signs with.
func TestImmudbAnchorOptionsAreValidated(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	sealedSec := batch.Root.NotaryTsTo / 1000
	// Anchored two days after sealing: only the freshness bound can reject it.
	b.AnchorRefs[batch.RootID] = immudbRefs(immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+48*3600))
	base := Options{ImmudbPublicKey: &key.PublicKey, ExpectedImmudbDatabase: "notarydb", RequireAnchor: RequireAnchor{Immudb: true}}

	t.Run("a late anchor fails under the default bound", func(t *testing.T) {
		assert.Equal(t, 1, run(t, n, b, base).ExitCode)
	})
	t.Run("NoAnchorDelayLimit disables the check", func(t *testing.T) {
		o := base
		o.MaxAnchorDelay = NoAnchorDelayLimit
		assert.Equal(t, 0, run(t, n, b, o).ExitCode)
	})
	t.Run("another negative bound is refused, not read as no limit", func(t *testing.T) {
		o := base
		o.MaxAnchorDelay = -5 * time.Minute
		res := run(t, n, b, o)
		assert.Equal(t, 1, res.ExitCode)
		require.NotNil(t, res.ImmudbResult)
		assert.Contains(t, res.ImmudbResult.Detail, "invalid maximum anchor delay")
	})
	t.Run("a notary key is not an immudb key", func(t *testing.T) {
		o := base
		o.ImmudbPublicKey = n.Pub
		res := run(t, n, b, o)
		assert.Equal(t, 1, res.ExitCode)
		require.NotNil(t, res.ImmudbResult)
		assert.Contains(t, res.ImmudbResult.Detail, "ECDSA P-256")
	})
	t.Run("only tx_version 1 is accepted, whatever the other fields say", func(t *testing.T) {
		a := immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+5)
		a.TxVersion = 0
		b.AnchorRefs[batch.RootID] = immudbRefs(a)
		res := run(t, n, b, base)
		assert.Equal(t, 1, res.ExitCode)
		require.NotNil(t, res.ImmudbResult)
		assert.Contains(t, res.ImmudbResult.Detail, "unsupported immudb tx_version 0")
	})
}

// A record that already failed keeps its own failure: it takes no part in the
// duplicate-id rule, so it is neither reported as an informational duplicate nor
// has its detail replaced.
func TestFailedRecordIsNotClassifiedAsADuplicate(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	dupe := clone(b).Records[0]
	dupe.Proof.Offset = 99 // a copy of record 0 whose proof no longer fits the root
	b.Records = append(b.Records, dupe)

	res := run(t, n, b, Options{})
	require.Len(t, res.Records, 4)
	assert.Equal(t, StatusVerified, res.Records[0].Status)
	assert.Equal(t, StatusTampered, res.Records[3].Status)
	assert.Contains(t, res.Records[3].Detail, "merkle inclusion failed")
	assert.Empty(t, res.Duplicates, "the failed copy must not be reported as a duplicate")
}

// A root whose key is not its recomputed id is named for what it is, not as
// "missing" from the bundle.
func TestRootIDMismatchIsNamedOnItsRecords(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.SignedRoots["renamed"] = b.SignedRoots[batch.RootID]
	delete(b.SignedRoots, batch.RootID)
	for _, r := range b.Records {
		r.RootId = "renamed"
	}
	res := run(t, n, b, Options{})
	require.NotEmpty(t, res.Records)
	assert.NotContains(t, res.Records[0].Detail, "is not among the bundle's signed roots")
	assert.Contains(t, res.Records[0].Detail, "rejected")
}

// An unsupported record hash_alg fails that record, but is not "mixing".
func TestUnsupportedRecordHashAlgIsNotReportedAsMixing(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.Records[0].HashAlg = notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Empty(t, res.HashAlgProblem)
	assert.Equal(t, StatusTampered, res.Records[0].Status)
}

// A repeated anchor of one kind fails that backend only: the other backend's
// result stays what it would have been.
func TestRepeatedAnchorFailsOnlyItsOwnBackend(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	s3 := evidencetest.S3Anchor(notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	refs := &notaryv1.AnchorRefs{Refs: append(append([]*notaryv1.AnchorRef{}, s3.Refs...), s3.Refs...)} // two s3 anchors
	b.AnchorRefs[batch.RootID] = refs

	res := run(t, n, b, Options{})
	require.NotNil(t, res.S3Counts)
	require.NotNil(t, res.ImmudbCounts)
	assert.Equal(t, 1, res.S3Counts.Failed, "the repeated s3 anchor fails")
	assert.Zero(t, res.ImmudbCounts.Failed, "the immudb result is unaffected")
	assert.Equal(t, 1, res.ExitCode)
}
