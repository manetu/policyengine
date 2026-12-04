//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func spkiPEM(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestParsePublicKeyAcceptsMLDSA87(t *testing.T) {
	n := evidencetest.NewNotary(3, notaryv1.HashAlgorithm_SHA_384)
	k, err := ParsePublicKey(spkiPEM(t, n.Pub))
	require.NoError(t, err)
	got, ok := k.(*mldsa.PublicKey)
	require.True(t, ok, "%T", k)
	assert.True(t, got.Equal(n.Pub))
}

func TestParsePublicKeyRejectsClassicalAndOtherParameterSets(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = ParsePublicKey(spkiPEM(t, edPub))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported public key type")

	for name, params := range map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65()} {
		priv, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		_, err = ParsePublicKey(spkiPEM(t, priv.PublicKey()))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "only ML-DSA-87", name)

		_, err = NewKeyring(priv.PublicKey())
		require.Error(t, err, name)
	}
}

func TestNewKeyringRejectsEd25519(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = NewKeyring(edPub)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only ML-DSA-87")

	n := evidencetest.NewNotary(4, notaryv1.HashAlgorithm_SHA_384)
	_, err = NewKeyring(n.Pub, edPub)
	require.Error(t, err, "an Ed25519 key beside a valid one must still be refused")
}

func TestVerifySignatureMLDSA87(t *testing.T) {
	n := evidencetest.NewNotary(5, notaryv1.HashAlgorithm_SHA_384)
	msg := []byte("message")
	sig, err := n.Priv.SignDeterministic(msg, nil)
	require.NoError(t, err)
	assert.Len(t, sig, mldsa.MLDSA87().SignatureSize())
	assert.True(t, VerifySignature(n.Pub, msg, sig))

	// the context is empty: a signature made under a context does not verify
	ctxSig, err := n.Priv.SignDeterministic(msg, &mldsa.Options{Context: "x"})
	require.NoError(t, err)
	assert.False(t, VerifySignature(n.Pub, msg, ctxSig))

	assert.False(t, VerifySignature(n.Pub, []byte("other"), sig))
	assert.False(t, VerifySignature(n.Pub, msg, sig[:len(sig)-1]))
	assert.False(t, VerifySignature(n.Pub, msg, nil))
	assert.False(t, VerifySignature((*mldsa.PublicKey)(nil), msg, sig))

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	assert.False(t, VerifySignature(edPub, msg, ed25519.Sign(edPriv, msg)), "Ed25519 is not a supported signature algorithm")

	// ML-DSA signatures made without the deterministic option still verify
	hedged, err := n.Priv.Sign(rand.Reader, msg, nil)
	require.NoError(t, err)
	assert.True(t, VerifySignature(n.Pub, msg, hedged))
}
