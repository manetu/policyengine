//
//  Copyright © Manetu Inc. All rights reserved.
//

package verifyio

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func writePEM(t *testing.T, name string, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
	return path
}

func TestKeyLoadersAcceptOnlyTheRightKeyTypeAndNameTheFile(t *testing.T) {
	t.Parallel()
	notary, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	state, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	notaryPath := writePEM(t, "notary.pem", notary.PublicKey())
	statePath := writePEM(t, "state.pem", &state.PublicKey)

	keys, err := LoadNotaryKeys([]string{notaryPath, notaryPath})
	require.NoError(t, err)
	require.Len(t, keys, 2)
	_, err = LoadImmudbKey(statePath)
	require.NoError(t, err)

	// A key of the wrong kind is refused, and the error says which file it was.
	_, err = LoadNotaryKeys([]string{notaryPath, statePath})
	require.ErrorContains(t, err, statePath)
	require.ErrorContains(t, err, "must be ML-DSA-87")
	_, err = LoadImmudbKey(notaryPath)
	require.ErrorContains(t, err, notaryPath)
	require.ErrorContains(t, err, "must be ECDSA P-256")

	// So is a missing or unparseable file.
	_, err = LoadNotaryKeys([]string{filepath.Join(t.TempDir(), "absent.pem")})
	require.ErrorContains(t, err, "absent.pem")
	junk := filepath.Join(t.TempDir(), "junk.pem")
	require.NoError(t, os.WriteFile(junk, []byte("not a key"), 0o600))
	_, err = LoadImmudbKey(junk)
	require.ErrorContains(t, err, "junk.pem")
}

func TestKeyFileSizeIsCapped(t *testing.T) {
	notary, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	path := writePEM(t, "notary.pem", notary.PublicKey())
	info, err := os.Stat(path)
	require.NoError(t, err)

	old := MaxKeyFileBytes
	defer func() { MaxKeyFileBytes = old }()
	MaxKeyFileBytes = info.Size() - 1
	_, err = LoadNotaryKeys([]string{path})
	require.ErrorContains(t, err, "exceeds")
	MaxKeyFileBytes = info.Size()
	_, err = LoadNotaryKeys([]string{path})
	require.NoError(t, err)
}

func TestLoadNotaryKeys_KeyringFileAndStandardInput(t *testing.T) {
	dir := t.TempDir()
	a, b := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384), evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)
	ring := append(pemOf(t, a), pemOf(t, b)...)
	ringFile := filepath.Join(dir, "ring.pem")
	require.NoError(t, os.WriteFile(ringFile, ring, 0o600))

	t.Run("a keyring file yields every key", func(t *testing.T) {
		keys, err := LoadNotaryKeys([]string{ringFile})
		require.NoError(t, err)
		assert.Len(t, keys, 2)
	})
	t.Run("a keyring file and another file add up", func(t *testing.T) {
		one := filepath.Join(dir, "one.pem")
		require.NoError(t, os.WriteFile(one, pemOf(t, evidencetest.NewNotary(11, notaryv1.HashAlgorithm_SHA_384)), 0o600))
		keys, err := LoadNotaryKeys([]string{ringFile, one})
		require.NoError(t, err)
		assert.Len(t, keys, 3)
	})
	t.Run("standard input supplies a keyring", func(t *testing.T) {
		StdinKeySource = bytes.NewReader(ring)
		t.Cleanup(func() { StdinKeySource = nil })
		keys, err := LoadNotaryKeys([]string{StdinKey})
		require.NoError(t, err)
		assert.Len(t, keys, 2)
	})
	t.Run("standard input can be named only once", func(t *testing.T) {
		StdinKeySource = bytes.NewReader(ring)
		t.Cleanup(func() { StdinKeySource = nil })
		_, err := LoadNotaryKeys([]string{StdinKey, StdinKey})
		require.ErrorContains(t, err, "standard input can supply the keyring only once")
	})
	t.Run("an error from standard input names it, not a file", func(t *testing.T) {
		StdinKeySource = strings.NewReader("not pem")
		t.Cleanup(func() { StdinKeySource = nil })
		_, err := LoadNotaryKeys([]string{StdinKey})
		require.ErrorContains(t, err, "standard input")
	})
	t.Run("an oversized keyring is rejected, not truncated", func(t *testing.T) {
		old := MaxKeyFileBytes
		MaxKeyFileBytes = 100
		t.Cleanup(func() { MaxKeyFileBytes = old })
		_, err := LoadNotaryKeys([]string{ringFile})
		require.ErrorContains(t, err, "exceeds")
	})
}

func pemOf(t *testing.T, n *evidencetest.Notary) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(n.Pub)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
