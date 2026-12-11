//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// requireFIPS skips a test unless the runtime is in FIPS 140 mode. These tests
// exist to show that the verifier's whole cryptographic path uses approved
// primitives (`make test_fips`, the go-fips CI job), so outside that mode they
// would only repeat the ordinary tests.
func requireFIPS(t *testing.T) {
	t.Helper()
	if !fips140.Enabled() {
		t.Skip("not in FIPS 140 mode; run with GODEBUG=fips140=only (make test_fips)")
	}
	if strings.Contains(os.Getenv("GODEBUG"), "fips140=only") {
		require.True(t, fips140.Enabled(), "GODEBUG=fips140=only must enable FIPS mode")
	}
}

// TestMLDSAVerifiesUnderFIPSOnly proves ML-DSA-87 sign/verify is permitted when
// the Go runtime is in FIPS 140-only mode. Under that mode any non-approved
// algorithm panics or errors, so a pass here means the verifier's signature path
// uses only approved primitives.
func TestMLDSAVerifiesUnderFIPSOnly(t *testing.T) {
	requireFIPS(t)

	n := evidencetest.NewNotary(6, notaryv1.HashAlgorithm_SHA_384)
	msg := []byte("fips message")
	sig, err := n.Priv.SignDeterministic(msg, nil)
	require.NoError(t, err)
	assert.True(t, VerifySignature(n.Pub, msg, sig))
	assert.False(t, VerifySignature(n.Pub, []byte("other"), sig))
}

// The two hash algorithms a root may use give the standard digests under FIPS
// mode (known answers for "abc").
func TestDigestsUnderFIPSOnly(t *testing.T) {
	requireFIPS(t)

	got, err := Digest(notaryv1.HashAlgorithm_SHA_256, []byte("abc"))
	require.NoError(t, err)
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex.EncodeToString(got))
	got, err = Digest(notaryv1.HashAlgorithm_SHA_384, []byte("abc"))
	require.NoError(t, err)
	assert.Equal(t, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", hex.EncodeToString(got))
}

// A whole bundle, with its immudb anchor (ECDSA P-256 state signature), verifies
// under FIPS-only mode: every primitive on the verification path is approved.
func TestVerifyBundleWithImmudbAnchorUnderFIPSOnly(t *testing.T) {
	requireFIPS(t)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, alg := range algs {
		n, batch, b := oneBatch(t, alg)
		b.AnchorRefs[batch.RootID] = immudbRefs(immudbAnchor(t, key, batch.RootID, batch.Envelope, batch.Root.NotaryTsTo/1000+5))
		res := run(t, n, b, Options{ImmudbPublicKey: &key.PublicKey, ExpectedImmudbDatabase: "notarydb", RequireAnchor: RequireAnchor{Immudb: true}})
		assert.Equal(t, 0, res.ExitCode, "%s: %+v", alg, res.ImmudbResult)
	}
}
