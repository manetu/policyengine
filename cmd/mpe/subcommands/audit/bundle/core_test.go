//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	"github.com/manetu/policyengine/internal/cli/verifyio"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// chainedBundle seals rec-a/rec-b in one root and rec-c/rec-d in a second root
// that names the first as its predecessor.
func chainedBundle(alg notaryv1.HashAlgorithm) (*evidencetest.Notary, *evidencetest.Batch, *evidencetest.Batch, *notaryv1.VerificationBundle) {
	n := notaryFor(alg)
	first := batchOf(n, evidencetest.BatchOpts{}, 0, evidencetest.RecordPB("rec-a", "x"), evidencetest.RecordPB("rec-b", "x"))
	second := batchOf(n, evidencetest.BatchOpts{
		NotaryTs: sealedAtMs + 5000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash,
	}, 2, evidencetest.RecordPB("rec-c", "x"), evidencetest.RecordPB("rec-d", "x"))
	return n, first, second, evidencetest.NewBundle(first, second)
}

func TestRun_VerifiedBundleExitsZero(t *testing.T) {
	t.Parallel()
	for _, alg := range testAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			n, batch := twoRecordBatch(alg)
			code, stdout, stderr := verifyBundle(t, n, evidencetest.NewBundle(batch))
			require.Equal(t, 0, code, "%s\n%s", stdout, stderr)
			require.Contains(t, stdout, "Root "+batch.RootID+": VERIFIED")
			require.Contains(t, stdout, "hash "+alg.String())
			require.Contains(t, stdout, "Record rec-a: VERIFIED (leaf hash and merkle inclusion under the signed root verified; leaf="+
				hex.EncodeToString(batch.Records[0].LeafHash[:8])+"…, merkle=OK, root=")
			require.Contains(t, stdout, "Record rec-b: VERIFIED")
			require.Contains(t, stdout, "Root signature: OK")
			require.Contains(t, stdout, "Hash algorithm: "+alg.String())
			// one root that claims to be the first: no link was checked, which the
			// output must not present as verified continuity
			require.Contains(t, stdout, "Chain continuity: CAVEAT — no chain link was checked")
			require.NotContains(t, stdout, "chain links verified")
			require.Contains(t, stdout, "All 2 bundled records verified")
			require.Contains(t, stdout, "does not prove completeness")
			require.Contains(t, stdout, "RESULT: OK (exit 0)")
			require.NotContains(t, stdout, "signature verified", "a record has no signature of its own")
		})
	}
}

func TestRun_ChainedRootsVerify(t *testing.T) {
	t.Parallel()
	n, first, second, b := chainedBundle(notaryv1.HashAlgorithm_SHA_384)
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 0, code, stdout)
	require.Contains(t, stdout, "Root "+first.RootID+": VERIFIED")
	require.Contains(t, stdout, "Root "+second.RootID+": VERIFIED")
	require.Contains(t, stdout, "Chain continuity: OK")
	require.Contains(t, stdout, "All 4 bundled records verified")

	t.Run("broken link", func(t *testing.T) {
		t.Parallel()
		bad := batchOf(n, evidencetest.BatchOpts{
			NotaryTs: sealedAtMs + 5000, PrevRootID: first.RootID, PrevRootHash: bytes.Repeat([]byte{1}, 48),
		}, 2, evidencetest.RecordPB("rec-c", "x"))
		code, stdout, _ := verifyBundle(t, n, evidencetest.NewBundle(first, bad))
		require.Equal(t, 1, code)
		require.Contains(t, stdout, "Chain continuity: FAIL")
	})
}

func TestRun_RequireChainFlag(t *testing.T) {
	t.Parallel()
	n, _, second, _ := chainedBundle(notaryv1.HashAlgorithm_SHA_384)
	// Only the second root: its predecessor is outside the bundle, a caveat
	// unless --require-chain is given.
	b := evidencetest.NewBundle(second)

	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 0, code, stdout)
	require.Contains(t, stdout, "Chain continuity: CAVEAT")

	for _, flag := range []string{"--require-chain", "-c"} {
		code, stdout, _ = verifyBundle(t, n, b, flag)
		require.Equal(t, 1, code, flag)
		require.Contains(t, stdout, "Chain continuity: FAIL — --require-chain", flag)
	}
}

func TestRun_TamperedRecordPBExitsOne(t *testing.T) {
	t.Parallel()
	for _, alg := range testAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			n, batch := twoRecordBatch(alg)
			b := evidencetest.NewBundle(batch)
			// A different record under the same, genuinely sealed, leaf hash and proof.
			b.Records[1].RecordPb = evidencetest.RecordPB("rec-b", "edited")
			code, stdout, _ := verifyBundle(t, n, b)
			require.Equal(t, 1, code)
			require.Contains(t, stdout, "Record rec-a: VERIFIED")
			require.Contains(t, stdout, "Record rec-b: TAMPERED (leaf hash mismatch: record_pb has been modified")
			require.Contains(t, stdout, "RESULT: FAILED (exit 1)")
			require.Contains(t, stdout, "Bundle NOT fully verified: 1 of 2 bundled leaves verified")
		})
	}
}

func TestRun_TamperedMerkleProofExitsOne(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.Records[0].Proof.AuditPath[0].Hash[0] ^= 1
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "merkle inclusion failed")
	require.Contains(t, stdout, "merkle=FAIL")
}

func TestRun_RelabelledKeyID(t *testing.T) {
	t.Parallel()

	t.Run("key_id inside the signed root", func(t *testing.T) {
		t.Parallel()
		n := notaryFor(notaryv1.HashAlgorithm_SHA_384)
		batch := batchOf(n, evidencetest.BatchOpts{Mutate: func(r *notaryv1.SignedRoot) { r.KeyId = "0123456789abcdef" }},
			0, evidencetest.RecordPB("rec-a", "x"))
		code, stdout, _ := verifyBundle(t, n, evidencetest.NewBundle(batch))
		require.Equal(t, 1, code, stdout)
		require.Contains(t, stdout, "Root "+batch.RootID+": FAILED")
		require.Contains(t, stdout, "Root signature: TAMPERED")
		require.Contains(t, stdout, "RESULT: FAILED (exit 1)")
	})

	t.Run("key_id on the envelope signature", func(t *testing.T) {
		t.Parallel()
		n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
		b := evidencetest.NewBundle(batch)
		var env notaryv1.SignedEnvelope
		require.NoError(t, proto.Unmarshal(b.SignedRoots[batch.RootID], &env))
		env.Signatures[0].KeyId = "0123456789abcdef"
		raw, err := proto.Marshal(&env)
		require.NoError(t, err)
		b.SignedRoots[batch.RootID] = raw
		code, stdout, _ := verifyBundle(t, n, b)
		// A relabelled signature key_id looks exactly like a root signed by a key
		// the auditor has not pinned, so it is cannot-verify (exit 4), never a
		// pass: the output says to treat it as a possible forgery if no rotation
		// is known.
		require.Equal(t, 4, code, stdout)
		require.Contains(t, stdout, "key-id mismatch")
		require.Contains(t, stdout, "Root signature: CANNOT VERIFY")
		require.Contains(t, stdout, "RESULT: CANNOT VERIFY (exit 4)")
	})
}

func TestRun_WrongPinnedKeyIsCannotVerify(t *testing.T) {
	t.Parallel()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	other := evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)
	code, stdout, _ := verifyBundle(t, other, evidencetest.NewBundle(batch))
	require.Equal(t, 4, code, stdout)
	require.Contains(t, stdout, "key-id mismatch")
	require.Contains(t, stdout, "RESULT: CANNOT VERIFY (exit 4)")
}

func TestRun_RepeatedPublicKeyPinsAKeyring(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	other := evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(evidencetest.NewBundle(batch)))
	signerKey := writeTempFile(t, dir, "signer.pem", pemMLDSA(n.Pub))
	otherKey := writeTempFile(t, dir, "other.pem", pemMLDSA(other.Pub))

	code, stdout, _ := runCmd(t, []string{"--bundle", bundlePath, "-k", otherKey, "-k", signerKey})
	require.Equal(t, 0, code, stdout)
	require.Contains(t, stdout, "All 2 bundled records verified")

	code, _, stderr := runCmd(t, []string{"--bundle", bundlePath, "-k", signerKey, "-k", filepath.Join(dir, "nope.pem")})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load public key")
}

func TestRun_Ed25519NotaryKeyRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(evidencetest.NewBundle(batch)))
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edKey := writeTempFile(t, dir, "ed.pem", pemEd25519(pub))

	code, stdout, stderr := runCmd(t, []string{"--bundle", bundlePath, "--public-key", edKey})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load public key")
	require.Contains(t, stderr, "unsupported public key type")
	require.Empty(t, stdout)
}

func TestRun_ECDSANotaryKeyRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(evidencetest.NewBundle(batch)))
	ecKey := writeTempFile(t, dir, "ec.pem", pemECDSA(&newECDSAKey(t).PublicKey))

	code, stdout, stderr := runCmd(t, []string{"--bundle", bundlePath, "--public-key", ecKey})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "notary keys must be ML-DSA-87")
	require.Contains(t, stderr, "ECDSA P-256")
	require.Empty(t, stdout)

	// pinned alongside a valid key it is still refused: no silent downgrade
	n, _ := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	good := writeTempFile(t, dir, "good.pem", pemMLDSA(n.Pub))
	code, _, stderr = runCmd(t, []string{"--bundle", bundlePath, "-k", good, "-k", ecKey})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "notary keys must be ML-DSA-87")
}

func TestRun_MixedHashAlgExitsOne(t *testing.T) {
	t.Parallel()
	n384, n256 := notaryFor(notaryv1.HashAlgorithm_SHA_384), notaryFor(notaryv1.HashAlgorithm_SHA_256)
	// the same key signs both; its id does not depend on the hash algorithm
	first := batchOf(n384, evidencetest.BatchOpts{}, 0, evidencetest.RecordPB("rec-a", "x"))
	second := batchOf(n256, evidencetest.BatchOpts{NotaryTs: sealedAtMs + 5000}, 5, evidencetest.RecordPB("rec-b", "x"))
	code, stdout, _ := verifyBundle(t, n384, evidencetest.NewBundle(first, second))
	require.Equal(t, 1, code, stdout)
	require.Contains(t, stdout, "Hash algorithm: FAIL — hash_alg mixed within the bundle")
	require.Contains(t, stdout, "SHA_256")
	require.Contains(t, stdout, "SHA_384")
	require.Contains(t, stdout, "RESULT: FAILED (exit 1)")
}

// dupBundle seals record id "dup" twice plus one other record, the second copy
// having content chosen by tag2.
func dupBundle(alg notaryv1.HashAlgorithm, tag2 string) (*evidencetest.Notary, *evidencetest.Batch, *notaryv1.VerificationBundle) {
	n := notaryFor(alg)
	batch := batchOf(n, evidencetest.BatchOpts{Partition: 1}, 5,
		evidencetest.RecordPB("dup", "same"), evidencetest.RecordPB("other", "x"), evidencetest.RecordPB("dup", tag2))
	return n, batch, evidencetest.NewBundle(batch)
}

func TestRun_SameIDSameLeafHashIsInformational(t *testing.T) {
	t.Parallel()
	for _, alg := range testAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			n, batch, b := dupBundle(alg, "same")
			code, stdout, _ := verifyBundle(t, n, b)
			require.Equal(t, 0, code, stdout)
			require.Contains(t, stdout, "Note: record id dup appears at 2 positions with identical content")
			require.Contains(t, stdout, "(partition 1, offset 5) leaf_hash "+hex.EncodeToString(batch.Records[0].LeafHash))
			require.Contains(t, stdout, "(partition 1, offset 7)")
			require.Contains(t, stdout, "Informational only")
			require.NotContains(t, stdout, "Duplicate records: FAIL")
			require.NotContains(t, stdout, "TAMPERED")
			// two distinct records at three leaves; the duplicated id counts once
			require.Contains(t, stdout, "All 2 distinct records verified (3 bundled leaves")
			require.Contains(t, stdout, "RESULT: OK (exit 0)")
		})
	}
}

func TestRun_SameIDDifferentLeafHashesFailsShowingBothLeaves(t *testing.T) {
	t.Parallel()
	for _, alg := range testAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			n, batch, b := dupBundle(alg, "different")
			code, stdout, _ := verifyBundle(t, n, b)
			require.Equal(t, 1, code, stdout)
			require.Contains(t, stdout, "Duplicate records: FAIL — record id dup appears at 2 positions with different content")
			first, second := hex.EncodeToString(batch.Records[0].LeafHash), hex.EncodeToString(batch.Records[2].LeafHash)
			require.NotEqual(t, first, second)
			var line string
			for _, l := range strings.Split(stdout, "\n") {
				if strings.HasPrefix(l, "Duplicate records: FAIL") {
					line = l
				}
			}
			require.Contains(t, line, "(partition 1, offset 5) leaf_hash "+first)
			require.Contains(t, line, "(partition 1, offset 7) leaf_hash "+second)
			require.NotContains(t, stdout, "Note: record id dup")
			require.Contains(t, stdout, "RESULT: FAILED (exit 1)")
		})
	}
}

func TestRun_RepeatedRequestedIDsAreADistinctFinding(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.RequestedIds = []string{"rec-a", "rec-b", "rec-a"}
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 1, code, stdout)
	require.Contains(t, stdout, "Requested ids: DUPLICATED — requested_ids repeats: [rec-a]")
	require.Contains(t, stdout, "not about the evidence")
	// the evidence itself has no duplicate: that finding must not fire
	require.NotContains(t, stdout, "Duplicate records")
	require.NotContains(t, stdout, "Note: record id")
	require.NotContains(t, stdout, "Requested ids: MISMATCH")
	require.NotContains(t, stdout, "Requested ids: OK")
	require.Contains(t, stdout, "Record rec-a: VERIFIED")
}

func TestRun_RequestedIDs(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)

	b := evidencetest.NewBundle(batch)
	b.RequestedIds = []string{"rec-a", "rec-b"}
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 0, code, stdout)
	require.Contains(t, stdout, "Requested ids: OK — all 2 declared requested_ids present (declaration is unsigned)")

	b = evidencetest.NewBundle(batch)
	b.RequestedIds = []string{"rec-a", "rec-b", "rec-zzz"}
	code, stdout, _ = verifyBundle(t, n, b)
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "Requested ids: MISMATCH — missing from bundle: [rec-zzz]; not in requested_ids: []")

	b = evidencetest.NewBundle(batch)
	b.RequestedIds = []string{"rec-a"}
	code, stdout, _ = verifyBundle(t, n, b)
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "not in requested_ids: [rec-b]")
}

func TestRun_NoSignedRootsIsMissingNotTampered(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.SignedRoots = map[string][]byte{}
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "Root signature: MISSING (bundle carries no signed roots")
	require.NotContains(t, stdout, "Root signature: TAMPERED")
}

func TestRun_RootFiledUnderWrongIDExitsOne(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.SignedRoots["not-the-real-id"] = b.SignedRoots[batch.RootID]
	delete(b.SignedRoots, batch.RootID)
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 1, code, stdout)
	require.Contains(t, stdout, "Root id: FAIL")
	require.Contains(t, stdout, "not-the-real-id")
}

func TestRun_EmptyBundleExitsOne(t *testing.T) {
	t.Parallel()
	n, _ := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	code, stdout, _ := verifyBundle(t, n, evidencetest.NewBundle())
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "Bundle contains no records — nothing verified")
}

func TestRun_ExpectRecordID(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)

	code, stdout, _ := verifyBundle(t, n, b, "--expect-record-id", "rec-b")
	require.Equal(t, 0, code, stdout)

	code, stdout, _ = verifyBundle(t, n, b, "--expect-record-id", "some-other-record")
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "Expected record: FAIL")
}

func TestRun_RetentionFloor(t *testing.T) {
	t.Parallel()
	n := notaryFor(notaryv1.HashAlgorithm_SHA_384)
	rel := batchOf(n, evidencetest.BatchOpts{Retention: &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RELATIVE, Duration: "P1D"}},
		0, evidencetest.RecordPB("rec-a", "x"))
	b := evidencetest.NewBundle(rel)

	// --trusted-now 0 is honored: the floor is then far in the past
	code, stdout, _ := verifyBundle(t, n, b, "--trusted-now", "0")
	require.Equal(t, 0, code, stdout)
	require.NotContains(t, stdout, "Retention floor: WARNING")

	// the real clock puts the floor after a 2023 root
	_, stdout, _ = verifyBundle(t, n, b)
	require.Contains(t, stdout, "Retention floor: WARNING")

	t.Run("unparseable policy fails closed with an explanation", func(t *testing.T) {
		t.Parallel()
		bad := batchOf(n, evidencetest.BatchOpts{Retention: &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_MODE_UNSPECIFIED}},
			0, evidencetest.RecordPB("rec-a", "x"))
		code, stdout, _ := verifyBundle(t, n, evidencetest.NewBundle(bad))
		require.Equal(t, 1, code)
		require.Contains(t, stdout, "Retention floor: ERROR — the retention policy could not be evaluated")
		require.Contains(t, stdout, "RESULT: FAILED (exit 1)")
	})
}

func TestRun_TrustedNowForms(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	for _, v := range []string{"2026-12-01T09:00:00Z", "2026-12-01", "now", "1796100000000", "0"} {
		code, _, stderr := verifyBundle(t, n, b, "--trusted-now", v)
		require.NotEqual(t, 3, code, "value %q: %s", v, stderr)
	}
	for _, v := range []string{"2026-12-01T09:00:00", "garbage", "1796100000"} {
		code, _, stderr := verifyBundle(t, n, b, "--trusted-now", v)
		require.Equal(t, 3, code, "value %q", v)
		require.Contains(t, stderr, "--trusted-now")
	}
}

// ---------------------------------------------------------------------------
// Anchors
// ---------------------------------------------------------------------------

func TestRun_RequireAnchor(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)

	code, stdout, _ := verifyBundle(t, n, b, "--require-anchor", "immudb")
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "immudb anchor: FAILED")
	require.Contains(t, stdout, "required immudb anchor is absent from bundle")

	code, stdout, _ = verifyBundle(t, n, b, "--require-anchor", "s3")
	require.Equal(t, 1, code)
	require.Contains(t, stdout, "s3 anchor: FAILED")

	code, stdout, _ = verifyBundle(t, n, b)
	require.Equal(t, 0, code, "an absent anchor is skipped unless required")
	require.Contains(t, stdout, "immudb anchor: SKIPPED — 0 verified, 0 failed, 1 skipped across 1 root(s)")
	require.Contains(t, stdout, "s3 anchor: SKIPPED")
	require.Contains(t, stdout, "Anchoring: NOT ANCHORED")

	code, _, stderr := verifyBundle(t, n, b, "--require-anchor", "bogus")
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "invalid --require-anchor type")

	code, _, stderr = verifyBundle(t, n, b, "--require-anchor", "immudb,s3")
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "cannot both be required")
}

func TestRun_S3Anchor(t *testing.T) {
	t.Parallel()
	for _, alg := range testAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			t.Parallel()
			n, batch := twoRecordBatch(alg)
			b := evidencetest.NewBundle(batch)
			b.AnchorRefs[batch.RootID] = evidencetest.S3Anchor(alg, batch.Envelope, batch.S3Key())

			// required and merely consistent: it cannot be shown to exist offline, so
			// it is refused, with the flag that accepts it named in the detail and
			// the fetch command that confirms existence still printed
			code, stdout, _ := verifyBundle(t, n, b, "--require-anchor", "s3")
			require.Equal(t, 1, code, stdout)
			require.Contains(t, stdout, "s3 anchor: FAILED")
			require.Contains(t, stdout, "s3 anchor failed: required s3 anchor is only consistency-checked")
			require.Contains(t, stdout, "--accept-s3-consistency-only")
			require.NotContains(t, stdout, "Options.", "library option names are rendered as flags")
			require.Contains(t, stdout, "aws s3api head-object")

			// not required: the consistent anchor is reported as before
			code, stdout, _ = verifyBundle(t, n, b)
			require.Equal(t, 0, code, stdout)
			require.Contains(t, stdout, "s3 anchor: CONSISTENT (bundle binding only, S3 not contacted)")

			// required and accepted, by the long and the short flag
			for _, accept := range []string{"--accept-s3-consistency-only", "-s"} {
				code, stdout, _ = verifyBundle(t, n, b, "--require-anchor", "s3", accept)
				require.Equal(t, 0, code, "%s\n%s", accept, stdout)
				require.Contains(t, stdout, "s3 anchor: CONSISTENT (bundle binding only, S3 not contacted)")
				require.Contains(t, stdout, "aws s3api head-object")
			}

			// the opt-in accepts consistency and nothing less
			b.AnchorRefs[batch.RootID] = evidencetest.S3Anchor(alg, []byte("some other envelope"), batch.S3Key())
			code, stdout, _ = verifyBundle(t, n, b, "--require-anchor", "s3", "--accept-s3-consistency-only")
			require.Equal(t, 1, code)
			require.Contains(t, stdout, "s3 anchor: FAILED")
			require.NotContains(t, stdout, "only consistency-checked", "a mismatch is reported as a mismatch")
		})
	}
}

func TestRun_ExpectS3Bucket(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.AnchorRefs[batch.RootID] = evidencetest.S3Anchor(notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())

	// the pin implies a required s3 anchor, which still cannot be shown to exist
	// offline, so it needs the opt-in like --require-anchor s3 does
	code, stdout, _ := verifyBundle(t, n, b, "--expect-s3-bucket", "evidence-bucket")
	require.Equal(t, 1, code, stdout)
	require.Contains(t, stdout, "only consistency-checked")

	code, stdout, _ = verifyBundle(t, n, b, "--expect-s3-bucket", "evidence-bucket", "--accept-s3-consistency-only")
	require.Equal(t, 0, code, stdout)
	require.NotContains(t, stdout, "bucket not pinned")

	code, stdout, _ = verifyBundle(t, n, b, "--expect-s3-bucket", "elsewhere", "--accept-s3-consistency-only")
	require.Equal(t, 1, code, stdout)
	require.Contains(t, stdout, "s3 anchor: FAILED")

	// the pin makes the s3 anchor mandatory, so stripping it cannot bypass it
	delete(b.AnchorRefs, batch.RootID)
	code, _, _ = verifyBundle(t, n, b, "--expect-s3-bucket", "evidence-bucket")
	require.Equal(t, 1, code)

	code, _, stderr := verifyBundle(t, n, b, "--expect-s3-bucket", "x", "--require-anchor", "immudb")
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "exactly one backend")
	code, _, stderr = verifyBundle(t, n, b, "--expect-s3-bucket", " ")
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "empty value")
}

func immudbFixture(t *testing.T, ts int64) (n *evidencetest.Notary, b *notaryv1.VerificationBundle, immudbKeyPath, dir string) {
	t.Helper()
	dir = t.TempDir()
	key := newECDSAKey(t)
	var batch *evidencetest.Batch
	n, batch = twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b = evidencetest.NewBundle(batch)
	b.AnchorRefs[batch.RootID] = evidencetest.ImmudbAnchor(key, "notarydb", batch.RootID, batch.Envelope, ts)
	return n, b, writeTempFile(t, dir, "immudb.pem", pemECDSA(&key.PublicKey)), dir
}

func TestRun_ImmudbAnchor(t *testing.T) {
	t.Parallel()
	n, b, keyPath, _ := immudbFixture(t, sealedAtMs/1000+5)

	code, stdout, _ := verifyBundle(t, n, b, "--immudb-public-key", keyPath)
	require.Equal(t, 0, code, stdout)
	require.Contains(t, stdout, "immudb anchor: VERIFIED")
	require.Contains(t, stdout, "RESULT: OK (exit 0)")
	require.NotContains(t, stdout, "Anchoring: NOT ANCHORED")

	t.Run("expected database", func(t *testing.T) {
		t.Parallel()
		code, stdout, _ := verifyBundle(t, n, b, "--immudb-public-key", keyPath, "--expect-immudb-database", "notarydb")
		require.Equal(t, 0, code, stdout)
		code, stdout, _ = verifyBundle(t, n, b, "--immudb-public-key", keyPath, "--expect-immudb-database", "not-this-one")
		require.Equal(t, 1, code)
		require.Contains(t, stdout, "database mismatch")
	})

	t.Run("wrong immudb key fails closed", func(t *testing.T) {
		t.Parallel()
		other := writeTempFile(t, t.TempDir(), "other.pem", pemECDSA(&newECDSAKey(t).PublicKey))
		code, stdout, _ := verifyBundle(t, n, b, "--immudb-public-key", other)
		require.Equal(t, 1, code)
		require.Contains(t, stdout, "immudb anchor: FAILED")
	})

	t.Run("flag validation", func(t *testing.T) {
		t.Parallel()
		code, _, stderr := verifyBundle(t, n, b, "--immudb-public-key", filepath.Join(t.TempDir(), "nope.pem"))
		require.Equal(t, 3, code)
		require.Contains(t, stderr, "failed to load immudb public key")

		code, _, stderr = verifyBundle(t, n, b, "--expect-immudb-database", "x")
		require.Equal(t, 3, code)
		require.Contains(t, stderr, "requires --immudb-public-key")

		code, _, stderr = verifyBundle(t, n, b, "--immudb-public-key", keyPath, "--require-anchor", "s3", "--expect-immudb-database", "x")
		require.Equal(t, 3, code)
		require.Contains(t, stderr, "cannot be combined with --require-anchor s3")
	})

	t.Run("a stripped anchor cannot pass the database pin", func(t *testing.T) {
		t.Parallel()
		stripped := cloneBundle(b)
		stripped.AnchorRefs = map[string]*notaryv1.AnchorRefs{}
		code, stdout, _ := verifyBundle(t, n, stripped, "--immudb-public-key", keyPath, "--expect-immudb-database", "notarydb")
		require.Equal(t, 1, code, stdout)
		require.Contains(t, stdout, "immudb anchor: FAILED")
	})
}

// The immudb anchor must have been written within --max-anchor-delay of the
// root being sealed (default 24h); 0 turns the check off.
func TestRun_MaxAnchorDelay(t *testing.T) {
	t.Parallel()
	n, b, keyPath, _ := immudbFixture(t, sealedAtMs/1000+3*24*3600)
	args := []string{"--immudb-public-key", keyPath}

	code, stdout, _ := verifyBundle(t, n, b, args...)
	require.Equal(t, 1, code, stdout)
	require.Contains(t, stdout, "immudb anchor: FAILED")
	require.Contains(t, stdout, "stale")

	for _, v := range []string{"7d", "168h", "0"} {
		code, stdout, _ = verifyBundle(t, n, b, append(append([]string{}, args...), "--max-anchor-delay", v)...)
		require.Equal(t, 0, code, "%s: %s", v, stdout)
		require.Contains(t, stdout, "immudb anchor: VERIFIED")
	}
	code, stdout, _ = verifyBundle(t, n, b, append(append([]string{}, args...), "--max-anchor-delay", "1h")...)
	require.Equal(t, 1, code, stdout)
}

func TestRun_MaxAnchorDelayRejectsBadValues(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	for _, v := range []string{"soon", "-5m", "400d", "0h", "1.5"} {
		code, _, stderr := verifyBundle(t, n, b, "--max-anchor-delay="+v)
		require.Equal(t, 3, code, v)
		require.Contains(t, stderr, "--max-anchor-delay", v)
	}
}

// A gate flag that is given but empty must be a usage error, never a silent
// "no requirement" that lets the run exit 0.
func TestRun_EmptyGateFlagsAreUsageErrors(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	for _, args := range [][]string{
		{"--expect-record-id="},
		{"--require-anchor="},
		{"--require-anchor=,"},
		{"--expect-immudb-database="},
	} {
		code, stdout, stderr := verifyBundle(t, n, b, args...)
		require.Equal(t, 3, code, "%v\n%s", args, stdout)
		require.Contains(t, stderr, "Error:", args)
	}
}

// --max-anchor-delay is meaningless without the key that makes the immudb
// anchor be checked, so it is refused rather than silently ignored.
func TestRun_MaxAnchorDelayRequiresImmudbKey(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	code, _, stderr := verifyBundle(t, n, b, "--max-anchor-delay=1h")
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--immudb-public-key")
}

// ---------------------------------------------------------------------------
// Input handling
// ---------------------------------------------------------------------------

func TestRun_MalformedInputExitsThree(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	good := evidencetest.NewBundle(batch)

	wrongType := cloneBundle(good)
	wrongType.Type = "something-else"
	wrongSchema := cloneBundle(good)
	wrongSchema.SchemaMajor = 99

	cases := map[string][]byte{
		"garbage":            []byte("not a protobuf bundle at all \xff\xfe"),
		"empty":              {},
		"old json bundle":    []byte(`{"schema_version":"1.0","records":[]}`),
		"truncated bundle":   evidencetest.Marshal(good)[:20],
		"wrong type":         evidencetest.Marshal(wrongType),
		"unsupported schema": evidencetest.Marshal(wrongSchema),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			code, stdout, stderr := runCmd(t, []string{
				"--bundle", writeTempFile(t, dir, "bundle.mpeb", data),
				"--public-key", writeTempFile(t, dir, "k.pem", pemMLDSA(n.Pub)),
			})
			require.Equal(t, 3, code, "stdout: %s", stdout)
			require.NotEmpty(t, stderr)
			require.Empty(t, stdout, "no verification result for input that is not a bundle")
		})
	}
}

func TestRun_UsageErrorsExitThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(evidencetest.NewBundle(batch)))
	keyPath := writeTempFile(t, dir, "k.pem", pemMLDSA(n.Pub))

	code, _, stderr := runCmd(t, []string{"--bundle", bundlePath})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--public-key is required")

	code, _, stderr = runCmd(t, []string{"--bundle", bundlePath, "--public-key", filepath.Join(dir, "nonexistent.pem")})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load public key")

	code, _, stderr = runCmd(t, []string{"--bundle", filepath.Join(dir, "nonexistent.mpeb"), "-k", keyPath})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load bundle")

	// A second positional argument (e.g. a flag value that lost its flag) must be
	// refused up front, not silently ignored.
	code, _, stderr = runCmd(t, []string{"-k", keyPath, bundlePath, "extra"})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "unexpected argument")
	require.Contains(t, stderr, "exactly one bundle file")

	// the removed per-record-signature flag is gone, not silently accepted
	require.NotContains(t, Usage(), "require-sealed")
	require.NotContains(t, Usage(), "UNVERIFIED")
}

func TestUsageDocumentsOnlyTheRealExitCodes(t *testing.T) {
	t.Parallel()
	u := Usage()
	require.Contains(t, u, "  0  every bundled record VERIFIED")
	require.Contains(t, u, "  1  tampering detected")
	require.Contains(t, u, "  3  bundle parse error")
	require.NotContains(t, u, "  2  ")
	require.Contains(t, u, "SHA-384")
	require.Contains(t, u, "[<bundle.mpeb> | -]")
	for _, f := range Flags {
		for _, name := range f.Names() {
			require.NotEqual(t, "require-sealed", name)
		}
	}
}

func TestRun_OversizedInputsExitThree(t *testing.T) {
	// not parallel: it shrinks the package-level cap
	dir := t.TempDir()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	bundleBytes := evidencetest.Marshal(evidencetest.NewBundle(batch))
	pubPEM := pemMLDSA(n.Pub)
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", bundleBytes)
	keyPath := writeTempFile(t, dir, "key.pem", pubPEM)

	oldMax := maxInputBytes
	defer func() { maxInputBytes = oldMax }()

	maxInputBytes = int64(len(bundleBytes)) - 1
	code, _, stderr := runCmd(t, []string{"--bundle", bundlePath, "--public-key", keyPath})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "exceeds")

	maxInputBytes = oldMax // the bundle fits again; only the key file is now too big
	oldKeyMax := verifyio.MaxKeyFileBytes
	defer func() { verifyio.MaxKeyFileBytes = oldKeyMax }()
	verifyio.MaxKeyFileBytes = int64(len(pubPEM)) - 1
	code, _, stderr = runCmd(t, []string{"--bundle", bundlePath, "--public-key", keyPath})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "exceeds")
}

func TestRun_BundleFromStdin(t *testing.T) {
	// not parallel: it replaces os.Stdin
	dir := t.TempDir()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	keyPath := writeTempFile(t, dir, "key.pem", pemMLDSA(n.Pub))

	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdin = r
	defer func() { os.Stdin = oldStdin }()
	data := evidencetest.Marshal(evidencetest.NewBundle(batch))
	go func() {
		_, _ = w.Write(data)
		_ = w.Close()
	}()

	code, stdout, _ := runCmd(t, []string{"--public-key", keyPath})
	require.Equal(t, 0, code)
	require.Contains(t, stdout, "VERIFIED")
}

func TestStdinNoticeOnlyForInteractiveInput(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	stdinNotice(&b, false)
	require.Empty(t, b.String(), "no notice when stdin is a pipe or file")
	stdinNotice(&b, true)
	require.Contains(t, b.String(), "as an argument")
}

// A panic is an internal error: exit 3, never Go's own panic exit code 2.
func TestRun_PanicExitsThree(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	code := Run(nil, &stdout, &stderr) // a nil command panics
	require.Equal(t, 3, code)
	require.Contains(t, stderr.String(), "internal error")
	require.NotContains(t, stderr.String(), "goroutine ")
	require.Empty(t, stdout.String())
}

// A bad flag value is reported before the bundle is read, so a typo does not
// wait behind a long read (or an interactive wait on standard input).
func TestRun_FlagValuesAreCheckedBeforeTheBundleIsRead(t *testing.T) {
	dir := t.TempDir()
	n, _ := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	keyPath := writeTempFile(t, dir, "key.pem", pemMLDSA(n.Pub))
	missing := filepath.Join(dir, "no-such-bundle.mpeb")

	for _, flag := range [][]string{{"--trusted-now", "yesterday-ish"}, {"--max-anchor-delay", "soon"}} {
		code, _, stderr := runCmd(t, append([]string{"--bundle", missing, "--public-key", keyPath}, flag...))
		require.Equal(t, 3, code)
		require.Contains(t, stderr, flag[0])
		require.NotContains(t, stderr, "failed to load bundle", "the flag error must come first")
	}
}

// --bundle (-b) is an alternative to the positional bundle, as in the service's
// own verify-bundle: it may sit anywhere among the flags, giving the bundle both
// ways is a usage error, and an empty value is refused rather than read as stdin.
func TestRun_BundleFlag(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	bundlePath := writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(evidencetest.NewBundle(batch)))
	keyPath := writeTempFile(t, dir, "k.pem", pemMLDSA(n.Pub))

	for name, args := range map[string][]string{
		"--bundle first":         {"--bundle", bundlePath, "-k", keyPath},
		"-b":                     {"-b", bundlePath, "-k", keyPath},
		"--bundle last":          {"-k", keyPath, "--bundle", bundlePath},
		"--bundle=<file>":        {"--bundle=" + bundlePath, "-k", keyPath},
		"positional (as before)": {"-k", keyPath, bundlePath},
	} {
		code, stdout, stderr := runCmd(t, args)
		require.Equal(t, 0, code, "%s: %s", name, stderr)
		require.Contains(t, stdout, "VERIFIED", name)
	}

	// the bundle given twice is refused, whichever spelling comes first
	for name, args := range map[string][]string{
		"flag and positional":       {"-k", keyPath, "--bundle", bundlePath, bundlePath},
		"short flag and positional": {"-k", keyPath, "-b", bundlePath, bundlePath},
	} {
		code, _, stderr := runCmd(t, args)
		require.Equal(t, 3, code, name)
		require.Contains(t, stderr, "give the bundle once", name)
	}

	// a second positional is still refused beside the flag
	code, _, stderr := runCmd(t, []string{"-k", keyPath, "--bundle", bundlePath, "extra", "more"})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "exactly one bundle file")

	// an empty value is an error (the service's verify-bundle also exits 3), not stdin
	code, _, stderr = runCmd(t, []string{"-k", keyPath, "--bundle", ""})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--bundle was given an empty value")

	// a missing file behind the flag is a load error like a missing positional
	code, _, stderr = runCmd(t, []string{"-k", keyPath, "--bundle", filepath.Join(dir, "nope.mpeb")})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load bundle")
}

func TestRun_BundleFlagDashReadsStdin(t *testing.T) {
	// not parallel: it replaces os.Stdin
	dir := t.TempDir()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	keyPath := writeTempFile(t, dir, "key.pem", pemMLDSA(n.Pub))

	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdin = r
	defer func() { os.Stdin = oldStdin }()
	data := evidencetest.Marshal(evidencetest.NewBundle(batch))
	go func() {
		_, _ = w.Write(data)
		_ = w.Close()
	}()

	code, stdout, stderr := runCmd(t, []string{"--public-key", keyPath, "--bundle", "-"})
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "VERIFIED")
}

func TestUsageDocumentsTheBundleFlag(t *testing.T) {
	t.Parallel()
	require.Contains(t, Usage(), "--bundle (-b) <file>")
	var found bool
	for _, f := range Flags {
		for _, name := range f.Names() {
			if name == "bundle" {
				found = true
				require.ElementsMatch(t, []string{"bundle", "b"}, f.Names())
			}
		}
	}
	require.True(t, found, "verify defines --bundle")
	// inspect shares the positional bundle but does not take the flag
	for _, f := range InspectFlags {
		require.NotContains(t, f.Names(), "bundle")
	}
}
