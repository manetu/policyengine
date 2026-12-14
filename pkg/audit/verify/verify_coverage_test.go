//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func TestVerifiedEnvelopeHashAlg(t *testing.T) {
	v := &VerifiedEnvelope{Root: &notaryv1.SignedRoot{HashAlg: notaryv1.HashAlgorithm_SHA_256}}
	assert.Equal(t, notaryv1.HashAlgorithm_SHA_256, v.HashAlg())
	v = &VerifiedEnvelope{Head: &notaryv1.SignedHead{HashAlg: notaryv1.HashAlgorithm_SHA_384}}
	assert.Equal(t, notaryv1.HashAlgorithm_SHA_384, v.HashAlg())
	assert.Equal(t, notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, (&VerifiedEnvelope{}).HashAlg())
}

func TestBuildImmudbStatePayload(t *testing.T) {
	p, err := buildImmudbStatePayload("db", 5, []byte{9, 9})
	require.NoError(t, err)
	assert.Equal(t, []byte{0, 0, 0, 2, 'd', 'b', 0, 0, 0, 0, 0, 0, 0, 5, 9, 9}, p)
	_, err = buildImmudbStatePayload("db", -1, nil)
	assert.Error(t, err)
}

func goodALHFields() ImmudbALHFields {
	return ImmudbALHFields{
		TxID: 3, PrevALH: make([]byte, 32), TS: 100, Version: 1, Nentries: 1,
		EH: make([]byte, 32), BlTxID: 2, BlRoot: make([]byte, 32), Metadata: []byte{1},
	}
}

func TestImmudbInnerHashAndALH(t *testing.T) {
	f := goodALHFields()
	in1, err := immudbInnerHash(f)
	require.NoError(t, err)
	// ts8 + ver2 + mdLen2 + md1 + nentries4 + eH32 + blTxID8 + blRoot32
	assert.Len(t, in1, 8+2+2+1+4+32+8+32)

	f0 := goodALHFields()
	f0.Version, f0.Metadata = 0, nil
	in0, err := immudbInnerHash(f0)
	require.NoError(t, err)
	assert.Len(t, in0, 8+2+2+32+8+32)

	// v1 without metadata: nil and empty metadata are equivalent.
	fn := goodALHFields()
	fn.Metadata = nil
	fe := goodALHFields()
	fe.Metadata = []byte{}
	a, err := immudbInnerHash(fn)
	require.NoError(t, err)
	b, err := immudbInnerHash(fe)
	require.NoError(t, err)
	assert.Equal(t, a, b)

	alh, err := ComputeImmudbALH(f)
	require.NoError(t, err)
	inner := sha256.Sum256(in1)
	buf := binary.BigEndian.AppendUint64(nil, 3)
	buf = append(buf, f.PrevALH...)
	buf = append(buf, inner[:]...)
	want := sha256.Sum256(buf)
	assert.Equal(t, want[:], alh)

	mut := func(fn func(*ImmudbALHFields)) ImmudbALHFields {
		x := goodALHFields()
		fn(&x)
		return x
	}
	bad := map[string]ImmudbALHFields{
		"version":      mut(func(x *ImmudbALHFields) { x.Version = 2 }),
		"short eH":     mut(func(x *ImmudbALHFields) { x.EH = []byte{1} }),
		"short blRoot": mut(func(x *ImmudbALHFields) { x.BlRoot = nil }),
		"v0 nentries":  mut(func(x *ImmudbALHFields) { x.Version = 0; x.Nentries = 0x10000 }),
		"v1 nentries":  mut(func(x *ImmudbALHFields) { x.Nentries = -1 }),
		"v1 md len":    mut(func(x *ImmudbALHFields) { x.Metadata = make([]byte, 0x10000) }),
	}
	for name, x := range bad {
		_, err := immudbInnerHash(x)
		assert.Error(t, err, name)
	}

	badALH := map[string]ImmudbALHFields{
		"neg txid":   mut(func(x *ImmudbALHFields) { x.TxID = -1 }),
		"neg bltx":   mut(func(x *ImmudbALHFields) { x.BlTxID = -1 }),
		"short prev": mut(func(x *ImmudbALHFields) { x.PrevALH = []byte{1} }),
		"bad inner":  mut(func(x *ImmudbALHFields) { x.Version = 7 }),
	}
	for name, x := range badALH {
		_, err := ComputeImmudbALH(x)
		assert.Error(t, err, name)
	}
}

func TestVerifyImmudbEntryHashAndStateRejects(t *testing.T) {
	// Negative tx id makes the state payload unbuildable.
	assert.False(t, verifyImmudbState("db", -1, []byte{1}, []byte{1}, nil))
	// Wrong entry hash.
	assert.False(t, verifyImmudbEntryHash([]byte{1}, "root", []byte("env")))
	// Inclusion proof with a wrong-size sibling at the exact required depth.
	assert.False(t, verifyImmudbInclusion(make([]byte, 32), [][]byte{{1}}, 2, make([]byte, 32)))
}

func TestKeyIDAndKeyringErrors(t *testing.T) {
	_, err := KeyID(struct{}{})
	assert.Error(t, err)

	p87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	id, err := KeyID(p87.PublicKey())
	require.NoError(t, err)
	assert.Len(t, id, 16)

	p44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	_, err = NewKeyring(p44.PublicKey())
	assert.Error(t, err)

	_, err = NewKeyring((*mldsa.PublicKey)(nil))
	assert.Error(t, err)

	// The same key twice is accepted and pinned once.
	kr, err := NewKeyring(p87.PublicKey(), p87.PublicKey())
	require.NoError(t, err)
	assert.Equal(t, []string{id}, kr.IDs())
}

func TestWalkProtoMalformed(t *testing.T) {
	noop := func(uint64, int, []byte) error { return nil }
	cases := map[string][]byte{
		"bad tag":          {0x80},
		"zero field":       {0x00, 0x00},
		"bad varint value": {0x08, 0x80},
		"short fixed64":    {0x09, 1, 2},
		"bad length":       {0x0a, 0x80},
		"truncated length": {0x0a, 0x05, 1},
		"short fixed32":    {0x0d, 1},
		"wire type 3":      {0x0b},
	}
	for name, b := range cases {
		assert.Error(t, walkProto(b, noop), name)
	}

	// Well-formed fields of every supported wire type are visited.
	var seen []int
	ok := []byte{0x08, 0x01, 0x11, 1, 2, 3, 4, 5, 6, 7, 8, 0x1a, 0x02, 'h', 'i', 0x25, 1, 2, 3, 4}
	require.NoError(t, walkProto(ok, func(_ uint64, w int, v []byte) error {
		seen = append(seen, w)
		if w == 2 {
			assert.Equal(t, []byte("hi"), v)
		}
		return nil
	}))
	assert.Equal(t, []int{0, 1, 2, 5}, seen)

	// A visitor error stops the walk.
	assert.Error(t, walkProto(ok, func(uint64, int, []byte) error { return assert.AnError }))

	// Malformed record bytes yield no embedded id.
	assert.Equal(t, "", EmbeddedRecordID([]byte{0x80}))
	assert.Equal(t, "", EmbeddedRecordID([]byte{0x0a, 0x01, 0x80}))
}

func TestEscapeControlAndClip(t *testing.T) {
	assert.Equal(t, "a\\x00b\\x1b\\u202e", escapeControl("a\x00b\x1b\u202e"))
	long := make([]byte, maxEchoLen+10)
	for i := range long {
		long[i] = 'x'
	}
	assert.Equal(t, maxEchoLen+len("…"), len(clip(string(long))))
}

func TestAnchorCountsDetailAndState(t *testing.T) {
	assert.Equal(t, "1 verified, 0 failed, 2 skipped across 3 root(s)", AnchorCounts{Verified: 1, Skipped: 2, Total: 3}.Detail())
	assert.Equal(t, "1 verified, 1 consistent, 0 failed, 1 skipped across 3 root(s)", AnchorCounts{Verified: 1, Consistent: 1, Skipped: 1, Total: 3}.Detail())
	assert.Equal(t, AnchorSetFailed, AnchorCounts{Failed: 1, Total: 1}.State())
	assert.Equal(t, AnchorSetVerified, AnchorCounts{Verified: 2, Total: 2}.State())
	assert.Equal(t, AnchorSetConsistent, AnchorCounts{Consistent: 2, Total: 2}.State())
	assert.Equal(t, AnchorSetPartial, AnchorCounts{Verified: 1, Skipped: 1, Total: 2}.State())
	assert.Equal(t, AnchorSetSkipped, AnchorCounts{Skipped: 2, Total: 2}.State())
}
