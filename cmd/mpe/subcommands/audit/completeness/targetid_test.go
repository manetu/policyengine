//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

// A checkpoint records the target its verdicts were judged against, and the
// pinned immudb state key is part of that standard: a resume under another key
// must be refused like a resume against another database.
func TestScanTargetIDBindsTheImmudbStateKey(t *testing.T) {
	keyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cmd := &cli.Command{}
	idA := scanTargetID(cmd, "https://notary.example", []string{"k1"}, anchorKeyID(&keyA.PublicKey))
	assert.Equal(t, idA, scanTargetID(cmd, "https://notary.example", []string{"k1"}, anchorKeyID(&keyA.PublicKey)), "stable")
	assert.NotEqual(t, idA, scanTargetID(cmd, "https://notary.example", []string{"k1"}, anchorKeyID(&keyB.PublicKey)), "a different immudb key is a different target")
	assert.NotEqual(t, idA, scanTargetID(cmd, "https://notary.example", []string{"k1"}, ""), "no key (S3) is a different target")
	assert.Empty(t, anchorKeyID(nil))
}
