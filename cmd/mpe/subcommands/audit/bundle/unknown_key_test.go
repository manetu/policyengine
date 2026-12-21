//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	"github.com/manetu/policyengine/internal/cli/verifyio"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// rotatedBundle is a chain signed across a key rotation: rec-old under the retired
// key, rec-new under the current one, linked by prev_root_id.
func rotatedBundle() (retired, current *evidencetest.Notary, b *notaryv1.VerificationBundle, firstRoot string) {
	retired = evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	current = evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)
	first := batchOf(retired, evidencetest.BatchOpts{}, 1, evidencetest.RecordPB("rec-old", "x"))
	second := batchOf(current, evidencetest.BatchOpts{
		NotaryTs: sealedAtMs + 60_000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash,
	}, 10, evidencetest.RecordPB("rec-new", "x"))
	return retired, current, evidencetest.NewBundle(first, second), first.RootID
}

func TestRun_RotatedKeyring(t *testing.T) {
	t.Parallel()
	retired, current, b, firstRoot := rotatedBundle()
	dir := t.TempDir()
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(b))
	currentOnly := writeTempFile(t, dir, "current.pem", pemMLDSA(current.Pub))
	retiredOnly := writeTempFile(t, dir, "retired.pem", pemMLDSA(retired.Pub))
	keyringFile := writeTempFile(t, dir, "keyring.pem", append(pemMLDSA(current.Pub), pemMLDSA(retired.Pub)...))

	t.Run("pinning only the current key is exit 4 and names the key to fetch", func(t *testing.T) {
		code, stdout, _ := runCmd(t, []string{"--bundle", bundlePath, "-k", currentOnly})
		require.Equal(t, 4, code, stdout)
		require.Contains(t, stdout, "Root "+firstRoot+": CANNOT VERIFY — signed by key_id "+retired.KeyID)
		require.Contains(t, stdout, "Record rec-old: CANNOT VERIFY")
		require.Contains(t, stdout, "Record rec-new: VERIFIED")
		require.Contains(t, stdout, "Root signature: CANNOT VERIFY (key-id mismatch, possible key rotation)")
		require.Contains(t, stdout, "key-id mismatch: cannot verify root "+firstRoot+", signed by key "+retired.KeyID+
			", which is not in your pinned keyring (pinned: "+current.KeyID+"). This may be a normal key rotation: obtain the retired keys")
		require.Contains(t, stdout, "re-run with --public-key for each")
		require.Contains(t, stdout, "treat this as a possible forgery")
		require.Contains(t, stdout, "Key ids this bundle needs: "+retired.KeyID)
		require.Contains(t, stdout, "1 bundled record verified; the rest sit under a root signed by an unpinned key.")
		require.Contains(t, stdout, "RESULT: CANNOT VERIFY (exit 4)")
		require.NotContains(t, stdout, "TAMPERED")
	})

	t.Run("pinning both keys, as two flags or one keyring file, verifies", func(t *testing.T) {
		code, stdout, _ := runCmd(t, []string{"--bundle", bundlePath, "-k", currentOnly, "-k", retiredOnly})
		require.Equal(t, 0, code, stdout)
		require.Contains(t, stdout, "RESULT: OK (exit 0)")

		code, stdout, _ = runCmd(t, []string{"--bundle", bundlePath, "-k", keyringFile})
		require.Equal(t, 0, code, stdout)
		require.Contains(t, stdout, "All 2 bundled records verified")
	})

	t.Run("--require-chain does not turn the unpinned predecessor into exit 1", func(t *testing.T) {
		code, stdout, _ := runCmd(t, []string{"--bundle", bundlePath, "-k", currentOnly, "--require-chain"})
		require.Equal(t, 4, code, stdout)
		require.Contains(t, stdout, "Chain continuity: CAVEAT — a root's predecessor is signed by a key you did not pin")
	})

	t.Run("a requested record that itself verified is called out", func(t *testing.T) {
		code, stdout, _ := runCmd(t, []string{"--bundle", bundlePath, "-k", currentOnly, "--expect-record-id", "rec-new"})
		require.Equal(t, 4, code, stdout)
		require.Contains(t, stdout, "The record you asked for (--expect-record-id) itself verified")
	})

	t.Run("a forged signature under a pinned key still wins: exit 1", func(t *testing.T) {
		forged := cloneBundle(b)
		for id, raw := range forged.SignedRoots {
			if id == firstRoot {
				continue // keep the retired-key root so an unknown key is present too
			}
			var env notaryv1.SignedEnvelope
			require.NoError(t, proto.Unmarshal(raw, &env))
			env.Signatures[0].Sig[3] ^= 0x01
			bad, err := proto.Marshal(&env)
			require.NoError(t, err)
			forged.SignedRoots[id] = bad
		}
		code, stdout, _ := verifyBundle(t, current, forged)
		require.Equal(t, 1, code, stdout)
		require.Contains(t, stdout, "Root signature: TAMPERED")
		require.Contains(t, stdout, "RESULT: FAILED (exit 1)")
		// the unknown-key root is still described as such, not as a failure
		require.Contains(t, stdout, "Root "+firstRoot+": CANNOT VERIFY")
	})
}

func TestRun_UnpinnedKeyIDIsSanitisedAndCapped(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	var env notaryv1.SignedEnvelope
	require.NoError(t, proto.Unmarshal(b.SignedRoots[batch.RootID], &env))
	env.Signatures[0].KeyId = "evil\x1b[2J\nkey"
	raw, err := proto.Marshal(&env)
	require.NoError(t, err)
	b.SignedRoots[batch.RootID] = raw

	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 4, code, stdout)
	require.NotContains(t, stdout, "\x1b", "a key_id from the bundle must not reach the terminal raw")
	require.Contains(t, stdout, `evil\x1b[2J\x0akey`)

	// a bundle with many unpinned roots does not flood the report
	retired := evidencetest.NewNotary(5, notaryv1.HashAlgorithm_SHA_384)
	many := evidencetest.NewBundle()
	for i := 0; i < 25; i++ {
		bt := batchOf(retired, evidencetest.BatchOpts{Partition: uint32(i)}, 0, evidencetest.RecordPB("r"+strings.Repeat("x", i+1), "x"))
		many.SignedRoots[bt.RootID] = bt.Envelope
		many.Records = append(many.Records, bt.Records...)
	}
	code, stdout, _ = verifyBundle(t, n, many)
	require.Equal(t, 4, code, stdout)
	require.Equal(t, maxMismatchRoots, strings.Count(stdout, "  key-id mismatch: cannot verify root"))
	require.Contains(t, stdout, "(and 15 more roots signed by keys that are not pinned)")
	require.Contains(t, stdout, "Key ids this bundle needs: "+retired.KeyID+"\n", "each needed key is listed once")
}

func TestRun_PublicKeyFromStandardInput(t *testing.T) { // not parallel: it sets a package-level hook
	retired, current, b, _ := rotatedBundle()
	dir := t.TempDir()
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(b))

	verifyio.StdinKeySource = strings.NewReader(string(pemMLDSA(current.Pub)) + string(pemMLDSA(retired.Pub)))
	t.Cleanup(func() { verifyio.StdinKeySource = nil })
	code, stdout, stderr := runCmd(t, []string{"--bundle", bundlePath, "-k", "-"})
	require.Equal(t, 0, code, stdout+stderr)
	require.Contains(t, stdout, "All 2 bundled records verified")
}

func TestRun_StandardInputCannotBeBothKeyringAndBundle(t *testing.T) {
	t.Parallel()
	_, current, _, _ := rotatedBundle()
	dir := t.TempDir()
	keyFile := writeTempFile(t, dir, "k.pem", pemMLDSA(current.Pub))

	for _, args := range [][]string{{"-k", "-"}, {"-k", keyFile, "-k", "-", "-"}} {
		code, stdout, stderr := runCmd(t, args)
		require.Equal(t, 3, code, args)
		require.Contains(t, stderr, "the bundle must be a file, not standard input")
		require.Empty(t, stdout)
	}
}

func TestRun_DamagedKeyringFileIsAKeyLoadError(t *testing.T) {
	t.Parallel()
	_, current, b, _ := rotatedBundle()
	dir := t.TempDir()
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(b))
	// a truncated second block must not quietly become a keyring of one
	damaged := append(pemMLDSA(current.Pub), []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")...)
	keyFile := writeTempFile(t, dir, "damaged.pem", damaged)

	code, stdout, stderr := runCmd(t, []string{"--bundle", bundlePath, "-k", keyFile})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load public key")
	require.Contains(t, stderr, "key 2 of the keyring")
	require.Empty(t, stdout)
}
