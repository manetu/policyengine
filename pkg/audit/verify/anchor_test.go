//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func s3Ref(t *testing.T, alg notaryv1.HashAlgorithm, env []byte, key string) *notaryv1.AnchorRefs {
	t.Helper()
	d, err := Digest(alg, env)
	require.NoError(t, err)
	return &notaryv1.AnchorRefs{Refs: []*notaryv1.AnchorRef{{Anchor: &notaryv1.AnchorRef_S3{S3: &notaryv1.S3Anchor{
		Bucket: "b", Key: key, VersionId: "v1", DigestAlg: alg, ContentDigest: d,
	}}}}}
}

func TestS3AnchorBinding(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)

	b.AnchorRefs[batch.RootID] = s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	res := run(t, n, b, Options{})
	assert.Equal(t, 0, res.ExitCode)
	require.NotNil(t, res.S3Result)
	assert.Equal(t, AnchorConsistent, res.S3Result.Status)
	assert.Contains(t, res.AnchorCmds["s3 "+batch.RootID], "head-object")

	// the anchor is unsigned, so it cannot pick a digest algorithm other than
	// the root's signed hash_alg, even a correct SHA-256 digest of the envelope
	b.AnchorRefs[batch.RootID] = s3Ref(t, notaryv1.HashAlgorithm_SHA_256, batch.Envelope, batch.S3Key())
	res = run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, AnchorFailed, res.S3Result.Status)
	assert.Contains(t, res.S3Result.Detail, "digest_alg")

	// a digest of some other envelope fails
	b.AnchorRefs[batch.RootID] = s3Ref(t, notaryv1.HashAlgorithm_SHA_384, []byte("other envelope"), batch.S3Key())
	res = run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, AnchorFailed, res.S3Result.Status)

	// an unspecified digest alg fails closed
	ref := s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	ref.Refs[0].GetS3().DigestAlg = notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED
	b.AnchorRefs[batch.RootID] = ref
	assert.Equal(t, 1, run(t, n, b, Options{}).ExitCode)
}

// The anchor is unsigned: its location fields are bound to the signed root, or
// pinned by the auditor, rather than believed.
func TestS3AnchorLocationBinding(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	anchor := func(mut func(*notaryv1.S3Anchor)) {
		refs := s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
		mut(refs.Refs[0].GetS3())
		b.AnchorRefs[batch.RootID] = refs
	}

	// a key other than the one the signed root implies fails, and no fetch
	// command is offered for it
	anchor(func(a *notaryv1.S3Anchor) { a.Key = "roots/0/other.pb" })
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, AnchorFailed, res.S3Result.Status)
	assert.Contains(t, res.S3Result.Detail, "key")
	assert.NotContains(t, res.AnchorCmds, "s3 "+batch.RootID)

	// the exact object version must be named
	anchor(func(a *notaryv1.S3Anchor) { a.VersionId = "" })
	res = run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Contains(t, res.S3Result.Detail, "version_id")

	// a pinned bucket must match; unpinned, the detail says so
	anchor(func(a *notaryv1.S3Anchor) {})
	res = run(t, n, b, Options{ExpectedS3Bucket: "b", AcceptS3ConsistencyOnly: true})
	assert.Equal(t, 0, res.ExitCode)
	assert.NotContains(t, res.S3Result.Detail, "not pinned")
	res = run(t, n, b, Options{ExpectedS3Bucket: "elsewhere", AcceptS3ConsistencyOnly: true})
	assert.Equal(t, 1, res.ExitCode)
	assert.Contains(t, res.S3Result.Detail, "bucket")
	res = run(t, n, b, Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Contains(t, res.S3Result.Detail, "bucket not pinned")
}

// A required s3 anchor is checked offline, so it can be consistent with the
// bundle but never shown to exist: whoever builds the bundle can attach a
// consistent anchor to an object that was never written. It satisfies a
// requirement only when the caller accepts that.
func TestRequiredS3AnchorNeedsTheConsistencyOnlyOptIn(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.AnchorRefs[batch.RootID] = s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	needS3 := RequireAnchor{S3: true}

	// not required: a consistent anchor passes, as before
	res := run(t, n, b, Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, AnchorConsistent, res.S3Result.Status)

	// required, no opt-in: refused, with the reason, yet the binding held so the
	// fetch command that confirms existence is still offered
	res = run(t, n, b, Options{RequireAnchor: needS3})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, AnchorFailed, res.S3Result.Status)
	assert.Contains(t, res.S3Result.Detail, "only consistency-checked")
	assert.Contains(t, res.S3Result.Detail, "Options.AcceptS3ConsistencyOnly")
	assert.Contains(t, res.AnchorCmds["s3 "+batch.RootID], "head-object")

	// required, opted in: passes as consistent, never as verified
	res = run(t, n, b, Options{RequireAnchor: needS3, AcceptS3ConsistencyOnly: true})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, AnchorConsistent, res.S3Result.Status)
	assert.Contains(t, res.AnchorCmds["s3 "+batch.RootID], "head-object")

	// a bucket pin implies the requirement, so it needs the opt-in too
	assert.Equal(t, 1, run(t, n, b, Options{ExpectedS3Bucket: "b"}).ExitCode)
	assert.Equal(t, 0, run(t, n, b, Options{ExpectedS3Bucket: "b", AcceptS3ConsistencyOnly: true}).ExitCode)

	// the opt-in accepts consistency, nothing less: a digest of another root, or
	// a stripped anchor, still fails
	b.AnchorRefs[batch.RootID] = s3Ref(t, notaryv1.HashAlgorithm_SHA_384, []byte("other envelope"), batch.S3Key())
	res = run(t, n, b, Options{RequireAnchor: needS3, AcceptS3ConsistencyOnly: true})
	assert.Equal(t, 1, res.ExitCode)
	assert.Contains(t, res.S3Result.Detail, "does not match")
	assert.NotContains(t, res.AnchorCmds, "s3 "+batch.RootID, "no fetch command for an anchor that does not bind")
	delete(b.AnchorRefs, batch.RootID)
	assert.Equal(t, 1, run(t, n, b, Options{RequireAnchor: needS3, AcceptS3ConsistencyOnly: true}).ExitCode)
}

func TestRequiredAnchorAbsent(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	assert.Equal(t, 1, run(t, n, b, Options{RequireAnchor: RequireAnchor{S3: true}}).ExitCode)
	assert.Equal(t, 1, run(t, n, b, Options{RequireAnchor: RequireAnchor{Immudb: true}}).ExitCode)
	assert.Equal(t, 0, run(t, n, b, Options{}).ExitCode)
}

func TestTwoAnchorsOfOneKindForARootFail(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	ref := s3Ref(t, notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	ref.Refs = append(ref.Refs, ref.Refs[0])
	b.AnchorRefs[batch.RootID] = ref
	assert.Equal(t, 1, run(t, n, b, Options{}).ExitCode)
}

// immudbAnchor builds a genuine single-entry immudb transaction holding the
// envelope under rootID, with its state signed by key. It uses
// evidencetest.ImmudbAnchor, which lays out the accumulator hash and state
// payload independently of the code under test, so a mistake in the verifier's
// own formulas cannot make these tests pass.
func immudbAnchor(t *testing.T, key *ecdsa.PrivateKey, rootID string, env []byte, ts int64) *notaryv1.ImmudbAnchor {
	t.Helper()
	refs := evidencetest.ImmudbAnchor(key, "notarydb", rootID, env, ts)
	require.Len(t, refs.GetRefs(), 1)
	return refs.GetRefs()[0].GetImmudb()
}

func immudbRefs(a *notaryv1.ImmudbAnchor) *notaryv1.AnchorRefs {
	return &notaryv1.AnchorRefs{Refs: []*notaryv1.AnchorRef{{Anchor: &notaryv1.AnchorRef_Immudb{Immudb: a}}}}
}

func TestImmudbAnchor(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	sealedSec := batch.Root.NotaryTsTo / 1000
	good := immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+5)
	opts := Options{ImmudbPublicKey: &key.PublicKey, ExpectedImmudbDatabase: "notarydb", RequireAnchor: RequireAnchor{Immudb: true}}

	b.AnchorRefs[batch.RootID] = immudbRefs(good)
	res := run(t, n, b, opts)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.ImmudbResult)
	require.NotNil(t, res.ImmudbResult)
	assert.Equal(t, AnchorVerified, res.ImmudbResult.Status)

	mutations := map[string]struct {
		mutate func(*notaryv1.ImmudbAnchor)
		want   string // a fragment of the failure the verifier must name
	}{
		"entry hash": {func(a *notaryv1.ImmudbAnchor) { a.EntryHash = append([]byte(nil), a.EntryHash...); a.EntryHash[0] ^= 1 }, "entry_hash_invalid"},
		"state signature": {func(a *notaryv1.ImmudbAnchor) {
			a.StateSignature = append([]byte(nil), a.StateSignature...)
			a.StateSignature[10] ^= 1
		}, "state_signature_invalid"},
		"tx hash":                        {func(a *notaryv1.ImmudbAnchor) { a.TxHash = append([]byte(nil), a.TxHash...); a.TxHash[0] ^= 1 }, "alh_binding_invalid"},
		"prev alh":                       {func(a *notaryv1.ImmudbAnchor) { a.TxPrevAlh = make([]byte, 32); a.TxPrevAlh[0] = 9 }, "alh_binding_invalid"},
		"stripped eh":                    {func(a *notaryv1.ImmudbAnchor) { a.TxEh = nil }, "inclusion_proof_skipped"},
		"stripped state":                 {func(a *notaryv1.ImmudbAnchor) { a.StateSignature = nil }, "state_signature_skipped"},
		"proof padding":                  {func(a *notaryv1.ImmudbAnchor) { a.InclusionProof = [][]byte{make([]byte, 32)} }, "inclusion_proof_invalid"},
		"other database":                 {func(a *notaryv1.ImmudbAnchor) { a.Database = "scratch" }, "database mismatch"},
		"nentries above 1 with no proof": {func(a *notaryv1.ImmudbAnchor) { a.TxNentries = 2 }, "inclusion_proof_invalid"},
		"unsupported tx_version":         {func(a *notaryv1.ImmudbAnchor) { a.TxVersion = 2 }, "unsupported immudb tx_version"},
	}
	for name, c := range mutations {
		t.Run(name, func(t *testing.T) {
			a := immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+5)
			c.mutate(a)
			b.AnchorRefs[batch.RootID] = immudbRefs(a)
			res := run(t, n, b, opts)
			assert.Equal(t, 1, res.ExitCode)
			require.NotNil(t, res.ImmudbResult)
			assert.Equal(t, AnchorFailed, res.ImmudbResult.Status)
			assert.Contains(t, res.ImmudbResult.Detail, c.want)
		})
	}

	// Freshness is tested on anchors that are otherwise genuine (the ALH and the
	// state signature are computed over the tx_ts under test), so only the
	// freshness bound can reject them.
	for name, c := range map[string]struct {
		txTs int64
		want string
	}{
		"stale":             {sealedSec + 48*3600, "stale"},
		"predates the root": {sealedSec - 3600, "predates"},
	} {
		t.Run(name, func(t *testing.T) {
			b.AnchorRefs[batch.RootID] = immudbRefs(immudbAnchor(t, key, batch.RootID, batch.Envelope, c.txTs))
			res := run(t, n, b, opts)
			assert.Equal(t, 1, res.ExitCode)
			require.NotNil(t, res.ImmudbResult)
			assert.Equal(t, AnchorFailed, res.ImmudbResult.Status)
			assert.Contains(t, res.ImmudbResult.Detail, c.want)
		})
	}
	t.Run("anchor of a different envelope", func(t *testing.T) {
		a := immudbAnchor(t, key, batch.RootID, []byte("some other root envelope"), sealedSec+5)
		b.AnchorRefs[batch.RootID] = immudbRefs(a)
		assert.Equal(t, 1, run(t, n, b, opts).ExitCode)
	})
	t.Run("freshness check can be disabled", func(t *testing.T) {
		a := immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+48*3600)
		b.AnchorRefs[batch.RootID] = immudbRefs(a)
		o := opts
		o.MaxAnchorDelay = NoAnchorDelayLimit
		assert.Equal(t, 0, run(t, n, b, o).ExitCode)
	})
	t.Run("no key skips", func(t *testing.T) {
		b.AnchorRefs[batch.RootID] = immudbRefs(good)
		res := run(t, n, b, Options{})
		assert.Equal(t, 0, res.ExitCode)
		assert.Equal(t, AnchorSetSkipped, res.ImmudbCounts.State())
	})
	t.Run("a keyring is not an immudb key", func(t *testing.T) {
		b.AnchorRefs[batch.RootID] = immudbRefs(good)
		assert.Equal(t, 1, run(t, n, b, Options{ImmudbPublicKey: ring(t, n)}).ExitCode)
	})
}

func TestParsePublicKey(t *testing.T) {
	_, err := ParsePublicKey("garbage")
	assert.Error(t, err)
	_, err = ParsePublicKey("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	assert.Error(t, err)
}

// Inputs a hostile or broken bundle (or a careless caller) could supply must
// fail the anchor, never panic or pass it.
func TestImmudbAnchorRejectsDegenerateInputs(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	sealedSec := batch.Root.NotaryTsTo / 1000
	opts := Options{ImmudbPublicKey: &key.PublicKey, RequireAnchor: RequireAnchor{Immudb: true}}

	fails := func(t *testing.T, a *notaryv1.ImmudbAnchor, o Options) {
		t.Helper()
		b.AnchorRefs[batch.RootID] = immudbRefs(a)
		var res Result
		require.NotPanics(t, func() { res = run(t, n, b, o) })
		assert.Equal(t, 1, res.ExitCode)
		require.NotNil(t, res.ImmudbResult)
		assert.Equal(t, AnchorFailed, res.ImmudbResult.Status)
		assert.NotEmpty(t, res.ImmudbResult.Detail)
	}

	t.Run("a nil *ecdsa.PublicKey", func(t *testing.T) {
		o := opts
		o.ImmudbPublicKey = (*ecdsa.PublicKey)(nil) // a non-nil interface holding a nil pointer
		fails(t, immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+5), o)
	})
	t.Run("tx_id zero", func(t *testing.T) {
		a := immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+5)
		a.TxId = 0
		fails(t, a, opts)
	})
	t.Run("tx_id beyond int64", func(t *testing.T) {
		a := immudbAnchor(t, key, batch.RootID, batch.Envelope, sealedSec+5)
		a.TxId = 1 << 63
		fails(t, a, opts)
	})
	t.Run("negative tx_ts", func(t *testing.T) {
		fails(t, immudbAnchor(t, key, batch.RootID, batch.Envelope, -1), opts)
	})
}
