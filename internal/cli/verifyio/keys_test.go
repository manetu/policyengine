//
//  Copyright © Manetu Inc. All rights reserved.
//

package verifyio

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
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
