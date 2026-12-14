//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func TestBigEndianHelpers(t *testing.T) {
	assert.Equal(t, []byte{0, 0, 0, 0, 0, 0, 1, 2}, LongToBEBytes(0x0102))
	assert.Equal(t, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, LongToBEBytes(-1))

	b, err := IntToBEBytes(0x01020304)
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3, 4}, b)
	_, err = IntToBEBytes(-1)
	assert.Error(t, err)
	_, err = IntToBEBytes(0x100000000)
	assert.Error(t, err)

	s, err := ShortToBEBytes(0xFFFF)
	require.NoError(t, err)
	assert.Equal(t, []byte{0xff, 0xff}, s)
	_, err = ShortToBEBytes(-1)
	assert.Error(t, err)
	_, err = ShortToBEBytes(0x10000)
	assert.Error(t, err)
}

func TestB64URLRoundTrip(t *testing.T) {
	in := []byte{0xfb, 0xff, 0xfe, 0x01}
	enc := B64URLEncode(in)
	assert.Equal(t, "-__-AQ", enc)
	out, err := B64URLDecode(enc)
	require.NoError(t, err)
	assert.Equal(t, in, out)
	_, err = B64URLDecode("not base64!")
	assert.Error(t, err)
}

func TestImmudbHTreeLeaf(t *testing.T) {
	root := []byte("root-id")
	val := []byte("value")
	got, err := ImmudbHTreeLeaf(root, val)
	require.NoError(t, err)

	vh := sha256.Sum256(append([]byte{0}, val...))
	key := append([]byte{0}, root...)
	pre := []byte{0, 0, 0, byte(len(key))}
	pre = append(pre, key...)
	pre = append(pre, vh[:]...)
	inner := sha256.Sum256(pre)
	want := sha256.Sum256(append([]byte{0}, inner[:]...))
	assert.Equal(t, want[:], got)
}

func TestS3RootKey(t *testing.T) {
	assert.Equal(t, "0000000000000000042", PadNotaryTS(42))
	assert.Equal(t, "roots/7/0000000000000000042-abc.pb", S3RootKey(7, 42, "abc"))
}

func TestHashHelpersUnsupported(t *testing.T) {
	assert.True(t, SupportedHashAlg(notaryv1.HashAlgorithm_SHA_256))
	assert.True(t, SupportedHashAlg(notaryv1.HashAlgorithm_SHA_384))
	assert.False(t, SupportedHashAlg(notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED))
	assert.Panics(t, func() { mustDigest(notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, nil) })
}
