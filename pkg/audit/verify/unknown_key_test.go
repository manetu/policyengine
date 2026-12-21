//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// rotated builds a two-root chain signed across a key rotation: the first root
// under the retired key, the second under the current one. Offsets and times are
// chosen so the chain links and orders correctly.
func rotated(t *testing.T) (retired, current *evidencetest.Notary, first, second *evidencetest.Batch, bundle *notaryv1.VerificationBundle) {
	t.Helper()
	retired = evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	current = evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)
	first = retired.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("old", "x"), Offset: 1})
	second = current.BuildBatch(evidencetest.BatchOpts{
		Partition: 0, NotaryTs: 1_900_000_060_000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash,
	}, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("new", "x"), Offset: 10})
	return retired, current, first, second, evidencetest.NewBundle(first, second)
}

func keyring(t *testing.T, ns ...*evidencetest.Notary) *Keyring {
	t.Helper()
	keys := make([]interface{}, 0, len(ns))
	for _, n := range ns {
		keys = append(keys, n.Pub)
	}
	kr, err := NewKeyring(keys...)
	require.NoError(t, err)
	return kr
}

func verifyWith(t *testing.T, b *notaryv1.VerificationBundle, kr *Keyring, opts Options) Result {
	t.Helper()
	res, err := VerifyBundle(b, kr, testNow, opts)
	require.NoError(t, err)
	return res
}

func TestUnpinnedKeyIsCannotVerifyNotTampered(t *testing.T) {
	retired, current, first, _, b := rotated(t)

	t.Run("pinning both keys verifies the chain", func(t *testing.T) {
		res := verifyWith(t, b, keyring(t, retired, current), Options{})
		assert.Equal(t, 0, res.ExitCode, "%+v", res)
		assert.Nil(t, res.KeyMismatch)
		assert.Equal(t, ChainOK, res.ChainStatus)
	})

	t.Run("pinning only the current key is exit 4 and names what is missing", func(t *testing.T) {
		res := verifyWith(t, b, keyring(t, current), Options{})
		assert.Equal(t, ExitUnknownKey, res.ExitCode)
		assert.Equal(t, SetIncomplete, res.SetStatus)
		assert.False(t, res.RootSigOK)
		require.NotNil(t, res.KeyMismatch)
		assert.Equal(t, []UnpinnedRoot{{RootID: first.RootID, KeyID: retired.KeyID}}, res.KeyMismatch.Roots)
		assert.Equal(t, []string{retired.KeyID}, res.KeyMismatch.NeededKeyIDs)
		assert.Equal(t, []string{current.KeyID}, res.KeyMismatch.PinnedKeyIDs)
		assert.Equal(t, 1, res.KeyMismatch.VerifiedRecords)
		assert.Nil(t, res.KeyMismatch.ExpectedRecordVerified)
		// the record under the retired key cannot be checked, which is not tampering
		var statuses []IntegrityStatus
		for _, r := range res.Records {
			statuses = append(statuses, r.Status)
		}
		assert.ElementsMatch(t, []IntegrityStatus{StatusUnverifiable, StatusVerified}, statuses)
		assert.Contains(t, res.Records[0].Detail+res.Records[1].Detail, "key-id mismatch, possible key rotation")
	})

	t.Run("RequireChain does not turn the unpinned predecessor into exit 1", func(t *testing.T) {
		res := verifyWith(t, b, keyring(t, current), Options{RequireChain: true})
		assert.Equal(t, ExitUnknownKey, res.ExitCode)
		assert.Equal(t, ChainCaveat, res.ChainStatus)
		assert.Contains(t, res.ChainDetail, "signed by a key you did not pin")
	})

	t.Run("a requested record that itself verified is reported as proven", func(t *testing.T) {
		res := verifyWith(t, b, keyring(t, current), Options{ExpectedRecordID: "new"})
		assert.Equal(t, ExitUnknownKey, res.ExitCode)
		require.NotNil(t, res.KeyMismatch)
		require.NotNil(t, res.KeyMismatch.ExpectedRecordVerified)
		assert.True(t, *res.KeyMismatch.ExpectedRecordVerified)
	})

	t.Run("a requested record under the unpinned key is cannot-verify, not missing", func(t *testing.T) {
		res := verifyWith(t, b, keyring(t, current), Options{ExpectedRecordID: "old"})
		assert.Equal(t, ExitUnknownKey, res.ExitCode)
		assert.False(t, res.ExpectedRecordMissing)
		require.NotNil(t, res.KeyMismatch.ExpectedRecordVerified)
		assert.False(t, *res.KeyMismatch.ExpectedRecordVerified)
	})

	t.Run("a requested record the bundle does not carry is still a failure", func(t *testing.T) {
		res := verifyWith(t, b, keyring(t, current), Options{ExpectedRecordID: "nowhere"})
		assert.Equal(t, 1, res.ExitCode)
		assert.True(t, res.ExpectedRecordMissing)
		assert.Nil(t, res.KeyMismatch)
	})
}

// flipSignatureByte returns env with one signature byte changed: a forged
// signature under the key it names.
func flipSignatureByte(t *testing.T, env []byte) []byte {
	t.Helper()
	var e notaryv1.SignedEnvelope
	require.NoError(t, proto.Unmarshal(env, &e))
	require.NotEmpty(t, e.Signatures)
	e.Signatures[0].Sig[3] ^= 0x01
	out, err := proto.Marshal(&e)
	require.NoError(t, err)
	return out
}

func TestAnotherFailureWinsOverAnUnknownKey(t *testing.T) {
	retired, current, _, second, b := rotated(t)
	kr := keyring(t, current)

	t.Run("a forged signature under a pinned key is exit 1", func(t *testing.T) {
		forged := evidencetest.NewBundle()
		forged.SignedRoots = map[string][]byte{}
		for id, env := range b.SignedRoots {
			forged.SignedRoots[id] = env
		}
		forged.Records = b.Records
		forged.SignedRoots[second.RootID] = flipSignatureByte(t, second.Envelope)
		res := verifyWith(t, forged, kr, Options{})
		assert.Equal(t, 1, res.ExitCode)
		assert.Nil(t, res.KeyMismatch)
		require.Contains(t, res.RootFailures, second.RootID)
		assert.Equal(t, FailBadSignature, res.RootFailures[second.RootID].Kind)
	})

	t.Run("a tampered record is exit 1", func(t *testing.T) {
		tampered := clone(b)
		for _, r := range tampered.Records {
			if r.RecordId == "new" {
				r.RecordPb = evidencetest.RecordPB("new", "changed")
			}
		}
		res := verifyWith(t, tampered, kr, Options{})
		assert.Equal(t, 1, res.ExitCode)
		assert.Nil(t, res.KeyMismatch)
	})

	t.Run("a signature that names no key_id is malformed, not a rotation", func(t *testing.T) {
		blank := clone(b)
		blank.SignedRoots[second.RootID] = current.EnvelopeWith(RootPayloadType, mustPayloadOf(t, second.Root),
			notaryv1.SignatureAlgorithm_ML_DSA_87, "")
		res := verifyWith(t, blank, keyring(t, retired, current), Options{})
		assert.Equal(t, 1, res.ExitCode)
		assert.Nil(t, res.KeyMismatch)
	})

	t.Run("a bundle with no records asserts nothing and is exit 1", func(t *testing.T) {
		rootsOnly := clone(b)
		rootsOnly.Records = nil
		res := verifyWith(t, rootsOnly, kr, Options{})
		assert.Equal(t, 1, res.ExitCode)
		assert.Nil(t, res.KeyMismatch)
	})

	t.Run("no root signed by a pinned key at all is still exit 4, never 0", func(t *testing.T) {
		stranger := evidencetest.NewNotary(11, notaryv1.HashAlgorithm_SHA_384)
		res := verifyWith(t, b, keyring(t, stranger), Options{})
		assert.Equal(t, ExitUnknownKey, res.ExitCode)
		require.NotNil(t, res.KeyMismatch)
		assert.ElementsMatch(t, []string{retired.KeyID, current.KeyID}, res.KeyMismatch.NeededKeyIDs)
		assert.Zero(t, res.KeyMismatch.VerifiedRecords)
	})
}

func mustPayloadOf(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	require.NoError(t, err)
	return b
}

func pemOf(t *testing.T, n *evidencetest.Notary) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(n.Pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestParsePublicKeys(t *testing.T) {
	a := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)

	t.Run("a concatenated keyring yields every key, in order", func(t *testing.T) {
		keys, err := ParsePublicKeys(pemOf(t, a) + "\n" + pemOf(t, b))
		require.NoError(t, err)
		require.Len(t, keys, 2)
		kr, err := NewKeyring(keys...)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{a.KeyID, b.KeyID}, kr.IDs(), "both keys are pinned under their derived ids")
	})
	t.Run("one key is a keyring of one", func(t *testing.T) {
		keys, err := ParsePublicKeys(pemOf(t, a))
		require.NoError(t, err)
		assert.Len(t, keys, 1)
	})
	t.Run("ParsePublicKey still takes exactly one", func(t *testing.T) {
		_, err := ParsePublicKey(pemOf(t, a) + pemOf(t, b))
		require.ErrorContains(t, err, "more than one PEM block")
	})

	for name, c := range map[string]struct{ in, want string }{
		"empty":                  {"", "no PEM block"},
		"not PEM":                {"hello", "no PEM block"},
		"trailing garbage":       {pemOf(t, a) + "not a pem block", "unexpected data after key 1"},
		"a damaged second block": {pemOf(t, a) + "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "key 2 of the keyring"},
		"a wrong block type": {pemOf(t, a) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})),
			"key 2 of the keyring"},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			_, err := ParsePublicKeys(c.in)
			require.ErrorContains(t, err, c.want)
		})
	}
}
