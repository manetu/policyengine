//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func TestVerifyBundleHappyPath(t *testing.T) {
	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			n, _, b := oneBatch(t, alg)
			res := run(t, n, b, Options{})
			assert.Equal(t, 0, res.ExitCode, "%+v", res)
			assert.True(t, res.RootSigOK)
			assert.Equal(t, SetComplete, res.SetStatus)
			require.Len(t, res.Records, 3)
			for _, r := range res.Records {
				assert.Equal(t, StatusVerified, r.Status, r.Detail)
				require.NotNil(t, r.MerkleOK)
				assert.True(t, *r.MerkleOK)
			}
			assert.Equal(t, 3, res.DistinctRecords)
			assert.Empty(t, res.Duplicates)
			// one root that claims to be the first: no link was checked
			assert.Equal(t, ChainCaveat, res.ChainStatus)
		})
	}
}

func TestVerifyBundleSurvivesWireRoundTrip(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	dec, err := DecodeBundle(evidencetest.Marshal(b))
	require.NoError(t, err)
	res, err := VerifyBundle(dec, ring(t, n), testNow, Options{})
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
}

func TestSignedRootRebuiltBytesAreKept(t *testing.T) {
	// A producer that re-encodes the outer bundle (here: via proto.Clone and
	// Marshal) must not disturb the signed payload bytes carried inside.
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	again, err := DecodeBundle(evidencetest.Marshal(clone(b)))
	require.NoError(t, err)
	assert.Equal(t, 0, run(t, n, again, Options{}).ExitCode)
}

func TestExpectedRecordID(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	assert.Equal(t, 0, run(t, n, b, Options{ExpectedRecordID: "rec-b"}).ExitCode)
	res := run(t, n, b, Options{ExpectedRecordID: "rec-zzz"})
	assert.True(t, res.ExpectedRecordMissing)
	assert.Equal(t, 1, res.ExitCode)
}

func TestTamperedRecordBytes(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.Records[1].RecordPb[len(b.Records[1].RecordPb)-1] ^= 0x01
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, StatusTampered, res.Records[1].Status)
	assert.Contains(t, res.Records[1].Detail, "leaf hash mismatch")
	assert.Equal(t, StatusVerified, res.Records[0].Status)
}

func TestTamperedRecordWithRecomputedLeafHashFailsInclusion(t *testing.T) {
	// An attacker who rewrites record_pb AND the bundle's leaf_hash still cannot
	// reach the signed root.
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	rec := b.Records[0]
	rec.RecordPb = evidencetest.RecordPB("rec-a", "forged")
	rec.LeafHash = leafHash(t, rec.HashAlg, rec.RecordPb)
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Contains(t, res.Records[0].Detail, "merkle inclusion failed")
}

func TestRelabelledRecordID(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.Records[0].RecordId = "somebody-else"
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Contains(t, res.Records[0].Detail, "record_id mismatch")
}

func TestMerklePositionTamper(t *testing.T) {
	// Each case must fail for its own stated reason, so a regression that drops
	// one check cannot hide behind another.
	cases := map[string]struct {
		mut  func(*notaryv1.BundledRecord)
		want string
	}{
		"offset":     {func(r *notaryv1.BundledRecord) { r.Proof.Offset = 12 }, "does not reproduce the signed root hash"},
		"leaf index": {func(r *notaryv1.BundledRecord) { r.Proof.LeafIndex = 2 }, "want 1 for leaf 2 of 3"},
		"partition":  {func(r *notaryv1.BundledRecord) { r.Proof.Partition = 3 }, "disagrees with the signed root's partition"},
		"notary_ts":  {func(r *notaryv1.BundledRecord) { r.Proof.NotaryTs++ }, "disagrees with the signed root's notary_ts_to"},
		"flip side": {func(r *notaryv1.BundledRecord) {
			s := r.Proof.AuditPath[0]
			if s.Side == notaryv1.MerkleProof_Step_LEFT {
				s.Side = notaryv1.MerkleProof_Step_RIGHT
			} else {
				s.Side = notaryv1.MerkleProof_Step_LEFT
			}
		}, "on the wrong side"},
		"path hash": {func(r *notaryv1.BundledRecord) { r.Proof.AuditPath[0].Hash[0] ^= 1 }, "does not reproduce the signed root hash"},
		"short hash": {func(r *notaryv1.BundledRecord) {
			r.Proof.AuditPath[0].Hash = r.Proof.AuditPath[0].Hash[:31]
		}, "31 bytes, want 48"},
		"truncated path": {func(r *notaryv1.BundledRecord) { r.Proof.AuditPath = r.Proof.AuditPath[:1] }, "has 1 steps, want 2"},
		"overlong path": {func(r *notaryv1.BundledRecord) {
			for i := 0; i < 65; i++ {
				r.Proof.AuditPath = append(r.Proof.AuditPath, r.Proof.AuditPath[0])
			}
		}, "limit 64"},
		"unspecified side": {func(r *notaryv1.BundledRecord) {
			r.Proof.AuditPath[0].Side = notaryv1.MerkleProof_Step_SIDE_UNSPECIFIED
		}, "invalid audit-path side"},
		"no proof":     {func(r *notaryv1.BundledRecord) { r.Proof = nil }, "no merkle proof"},
		"no record_id": {func(r *notaryv1.BundledRecord) { r.RecordId = "" }, "carries no record_id"},
		"no record_pb": {func(r *notaryv1.BundledRecord) { r.RecordPb = nil }, "record_pb is missing"},
		"garbled pb":   {func(r *notaryv1.BundledRecord) { r.RecordPb = []byte{0xff, 0xff} }, "leaf hash mismatch"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
			tc.mut(b.Records[1])
			res := run(t, n, b, Options{})
			assert.Equal(t, 1, res.ExitCode)
			assert.Equal(t, StatusTampered, res.Records[1].Status)
			assert.Contains(t, res.Records[1].Detail, tc.want)
		})
	}
}

func TestRecordForAnotherRootIsRejected(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.Records[0].RootId = "no-such-root"
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Contains(t, res.Records[0].Detail, "not among the bundle's signed roots")
}

func TestRootEnvelopeRules(t *testing.T) {
	n, batch, _ := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	other := evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)

	mkRoot := func(mut func(*notaryv1.SignedRoot)) []byte {
		r := proto.Clone(batch.Root).(*notaryv1.SignedRoot)
		mut(r)
		return n.Envelope(RootPayloadType, mustPayload(t, r)) // no defaulting: signs exactly what mut left
	}
	cases := []struct {
		name string
		env  []byte
		want FailureKind
	}{
		{"unspecified signature alg", n.EnvelopeWith(RootPayloadType, mustPayload(t, batch.Root), notaryv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED, n.KeyID), FailUnspecifiedEnum},
		{"unknown signature alg", n.EnvelopeWith(RootPayloadType, mustPayload(t, batch.Root), notaryv1.SignatureAlgorithm(99), n.KeyID), FailUnspecifiedEnum},
		{"relabelled envelope key_id", n.EnvelopeWith(RootPayloadType, mustPayload(t, batch.Root), notaryv1.SignatureAlgorithm_ML_DSA_87, "0123456789abcdef"), FailUnpinnedKeyID},
		{"unpinned signer", other.SignRoot(proto.Clone(batch.Root).(*notaryv1.SignedRoot)), FailUnpinnedKeyID},
		{"signature without a key_id", n.EnvelopeWith(RootPayloadType, mustPayload(t, batch.Root), notaryv1.SignatureAlgorithm_ML_DSA_87, ""), FailUnpinnedKeyID},
		{"payload key_id differs", mkRoot(func(r *notaryv1.SignedRoot) { r.KeyId = "ffffffffffffffff" }), FailKeyIDMismatch},
		{"unknown format_version", mkRoot(func(r *notaryv1.SignedRoot) { r.FormatVersion = 3 }), FailUnknownFormatVersion},
		{"legacy format_version 1", mkRoot(func(r *notaryv1.SignedRoot) { r.FormatVersion = 1 }), FailUnknownFormatVersion},
		{"format_version zero", mkRoot(func(r *notaryv1.SignedRoot) { r.FormatVersion = 0 }), FailUnknownFormatVersion},
		{"unspecified hash_alg", mkRoot(func(r *notaryv1.SignedRoot) { r.HashAlg = notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED }), FailUnsupportedHashAlg},
		{"unknown hash_alg", mkRoot(func(r *notaryv1.SignedRoot) { r.HashAlg = 42 }), FailUnsupportedHashAlg},
		{"a head presented as a root", n.SignHead(&notaryv1.SignedHead{RootId: "x"}), FailUnknownPayloadType},
		{"garbage", []byte{0xff, 0xff, 0xff}, FailMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := VerifyEnvelope(ring(t, n), c.env, RootPayloadType)
			var ee *EnvelopeError
			require.ErrorAs(t, err, &ee)
			assert.Equal(t, c.want, ee.Kind, ee.Detail)

			// and through a bundle: the root is rejected, so is every record under it
			b := evidencetest.NewBundle(batch)
			b.SignedRoots[batch.RootID] = c.env
			res := run(t, n, b, Options{})
			assert.False(t, res.RootSigOK)
			if unknownKey[c.name] {
				// A named key the auditor has not pinned is cannot-verify (exit 4),
				// never tampering: see unknown_key_test.go.
				assert.Equal(t, ExitUnknownKey, res.ExitCode)
				require.NotNil(t, res.KeyMismatch)
				for _, r := range res.Records {
					assert.Equal(t, StatusUnverifiable, r.Status)
				}
				return
			}
			assert.Equal(t, 1, res.ExitCode)
			assert.Nil(t, res.KeyMismatch)
		})
	}
}

// unknownKey names the TestRootEnvelopeRules cases whose only fault is a signature
// key_id that no pinned key matches. A signature that names no key_id at all is
// malformed, not a rotation, and stays exit 1.
var unknownKey = map[string]bool{"relabelled envelope key_id": true, "unpinned signer": true}

func mustPayload(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	require.NoError(t, err)
	return b
}

func TestSignatureCountMustBeOne(t *testing.T) {
	n, batch, _ := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	var env notaryv1.SignedEnvelope
	require.NoError(t, proto.Unmarshal(batch.Envelope, &env))
	for name, sigs := range map[string][]*notaryv1.Signature{
		"none": nil,
		"two":  {env.Signatures[0], env.Signatures[0]},
	} {
		env.Signatures = sigs
		_, err := VerifyEnvelope(ring(t, n), mustPayload(t, &env))
		var ee *EnvelopeError
		require.ErrorAs(t, err, &ee, name)
		assert.Equal(t, FailSignatureCount, ee.Kind, name)
	}
}

func TestAlgMismatchRule3(t *testing.T) {
	// Only ML-DSA-87 keys exist, so exercise the rule by pinning a key whose
	// type disagrees with what the signature claims.
	n, batch, _ := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	kr := ring(t, n)
	entry := kr.keysByID[n.KeyID]
	entry.alg = notaryv1.SignatureAlgorithm(77) // a (pretend) other key type
	kr.keysByID[n.KeyID] = entry
	_, err := VerifyEnvelope(kr, batch.Envelope)
	var ee *EnvelopeError
	require.ErrorAs(t, err, &ee)
	assert.Equal(t, FailAlgMismatch, ee.Kind)
}

func TestTamperedSignedPayloadByte(t *testing.T) {
	// A byte flipped inside the embedded payload, with the outer envelope
	// re-encoded around it, must fail the signature.
	n, batch, _ := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	var env notaryv1.SignedEnvelope
	require.NoError(t, proto.Unmarshal(batch.Envelope, &env))
	env.Payload[len(env.Payload)-1] ^= 1
	_, err := VerifyEnvelope(ring(t, n), mustPayload(t, &env))
	var ee *EnvelopeError
	require.ErrorAs(t, err, &ee)
	assert.Equal(t, FailBadSignature, ee.Kind)
}

func TestPayloadTypeIsBoundBySignature(t *testing.T) {
	// A root payload re-labelled as a head fails: payload_type is in the PAE.
	n, batch, _ := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	var env notaryv1.SignedEnvelope
	require.NoError(t, proto.Unmarshal(batch.Envelope, &env))
	env.PayloadType = HeadPayloadType
	_, err := VerifyEnvelope(ring(t, n), mustPayload(t, &env))
	var ee *EnvelopeError
	require.ErrorAs(t, err, &ee)
	assert.Equal(t, FailBadSignature, ee.Kind)
}

func TestPAELayout(t *testing.T) {
	got := PAE("ab", []byte{1, 2, 3})
	want := []byte("MANETU-NOTARY-v1")
	want = append(want, 0, 0, 0, 0, 0, 0, 0, 2, 'a', 'b', 0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3)
	assert.Equal(t, want, got)
	assert.Equal(t, evidencetest.PAE("ab", []byte{1, 2, 3}), got)
}

func TestRootIDMismatch(t *testing.T) {
	n, batch, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	// File a genuine, validly signed root under the wrong id.
	b.SignedRoots["bogus"] = batch.Envelope
	delete(b.SignedRoots, batch.RootID)
	for _, r := range b.Records {
		r.RootId = "bogus"
	}
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.NotEmpty(t, res.RootIDMismatches)
}

func TestHashAlgMixingRejected(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	n256 := *n
	n256.Alg = notaryv1.HashAlgorithm_SHA_256
	a := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000}, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("a1", "x"), Offset: 0})
	b := n256.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: 1_900_000_000_000}, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("b1", "x"), Offset: 0})
	// each alone verifies
	assert.Equal(t, 0, run(t, n, evidencetest.NewBundle(a), Options{}).ExitCode)
	assert.Equal(t, 0, run(t, n, evidencetest.NewBundle(b), Options{}).ExitCode)
	res := run(t, n, evidencetest.NewBundle(a, b), Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Contains(t, res.HashAlgProblem, "mixed")
	assert.True(t, res.RootSigOK, "mixing is reported on its own; every signature still verified")
	assert.Equal(t, SetIncomplete, res.SetStatus)
}

// A partition that has sealed nothing signs a heartbeat over the offset -1 (as
// 2^64-1). The first batch that follows it starts at a small offset, which must
// not be read as going backwards.
func TestRootOrderingAfterNeverSealedHeartbeat(t *testing.T) {
	genesis := &notaryv1.SignedRoot{Partition: 3, NotaryTsTo: 10, FromSeq: ^uint64(0), ToSeq: ^uint64(0)}
	batch := func(from, to uint64) *notaryv1.SignedRoot {
		return &notaryv1.SignedRoot{Partition: 3, NotaryTsTo: 20, FromSeq: from, ToSeq: to, TreeSize: to - from + 1}
	}
	assert.Empty(t, checkRootOrdering(batch(0, 4), genesis))
	assert.Empty(t, checkRootOrdering(batch(7, 9), genesis))

	// The exemption is only for the genesis heartbeat, not for any root ending there.
	sealedAtMax := &notaryv1.SignedRoot{Partition: 3, NotaryTsTo: 10, FromSeq: 0, ToSeq: ^uint64(0), TreeSize: 5}
	assert.NotEmpty(t, checkRootOrdering(batch(0, 4), sealedAtMax))
	// An ordinary predecessor still enforces the offset rule.
	ordinary := &notaryv1.SignedRoot{Partition: 3, NotaryTsTo: 10, FromSeq: 0, ToSeq: 4, TreeSize: 5}
	assert.NotEmpty(t, checkRootOrdering(batch(4, 6), ordinary))
	assert.Empty(t, checkRootOrdering(batch(5, 6), ordinary))

	// A heartbeat must re-assert its predecessor's to_seq exactly.
	hb := func(from, to uint64) *notaryv1.SignedRoot {
		return &notaryv1.SignedRoot{Partition: 3, NotaryTsTo: 20, FromSeq: from, ToSeq: to}
	}
	assert.Empty(t, checkRootOrdering(hb(4, 4), ordinary))
	assert.NotEmpty(t, checkRootOrdering(hb(9, 9), ordinary))
	assert.NotEmpty(t, checkRootOrdering(hb(4, 9), ordinary))
	assert.Empty(t, checkRootOrdering(hb(^uint64(0), ^uint64(0)), genesis))
}

func TestRecordHashAlgMustMatchItsRoot(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.Records[0].HashAlg = notaryv1.HashAlgorithm_SHA_256
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.NotEmpty(t, res.HashAlgProblem)
	b.Records[0].HashAlg = notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED
	res = run(t, n, b, Options{})
	assert.Equal(t, StatusTampered, res.Records[0].Status)
	assert.Contains(t, res.Records[0].Detail, "unspecified")
}

func TestBundleGate(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	for name, mut := range map[string]func(*notaryv1.VerificationBundle){
		"wrong type":    func(x *notaryv1.VerificationBundle) { x.Type = "something-else" },
		"unknown major": func(x *notaryv1.VerificationBundle) { x.SchemaMajor = 2 },
		"zero major":    func(x *notaryv1.VerificationBundle) { x.SchemaMajor = 0 },
	} {
		c := clone(b)
		mut(c)
		_, err := VerifyBundle(c, ring(t, n), testNow, Options{})
		assert.Error(t, err, name)
		_, err = DecodeBundle(evidencetest.Marshal(c))
		assert.Error(t, err, name)
	}
	c := clone(b)
	c.SchemaMinor = 9
	assert.Equal(t, 0, run(t, n, c, Options{}).ExitCode, "a greater minor is accepted")
	_, err := DecodeBundle(nil)
	assert.Error(t, err)
	_, err = DecodeBundle([]byte("not a protobuf bundle at all"))
	assert.Error(t, err)
}

func TestEmptyBundleAssertsNothing(t *testing.T) {
	n, _, _ := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	res := run(t, n, evidencetest.NewBundle(), Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.True(t, res.RootSigMissing)
}

func TestChain(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	first := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c1", "x"), Offset: 0})
	second := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_001_000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c2", "x"), Offset: 1})

	res := run(t, n, evidencetest.NewBundle(first, second), Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, ChainOK, res.ChainStatus)

	// predecessor absent: caveat, a failure under RequireChain
	res = run(t, n, evidencetest.NewBundle(second), Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, ChainCaveat, res.ChainStatus)
	res = run(t, n, evidencetest.NewBundle(second), Options{RequireChain: true})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, ChainFailed, res.ChainStatus)

	// broken link
	bad := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_001_000, PrevRootID: first.RootID, PrevRootHash: make([]byte, 48)},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c2", "x"), Offset: 1})
	res = run(t, n, evidencetest.NewBundle(first, bad), Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, ChainFailed, res.ChainStatus)

	// ordering violation: successor not strictly later
	late := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c2", "x"), Offset: 1})
	res = run(t, n, evidencetest.NewBundle(first, late), Options{})
	assert.Equal(t, ChainFailed, res.ChainStatus)
}

// "chain links verified" must mean a link was compared. A root that claims to be
// the first, and a bundle with no root at all, show no continuity with earlier
// roots, so each is a caveat (never a failure, and not an exit code) rather than a
// vacuous OK.
func TestChainWithNoLinkCheckedIsACaveat(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	first := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c1", "x"), Offset: 0})
	second := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_001_000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c2", "x"), Offset: 1})
	other := n.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: 1_900_000_002_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c3", "x"), Offset: 0})

	// a lone genesis root, and two roots that both claim genesis
	for name, b := range map[string]*notaryv1.VerificationBundle{
		"one genesis root":  evidencetest.NewBundle(first),
		"two genesis roots": evidencetest.NewBundle(first, other),
	} {
		res := run(t, n, b, Options{})
		assert.Equal(t, 0, res.ExitCode, name)
		assert.Equal(t, ChainCaveat, res.ChainStatus, name)
		assert.Contains(t, res.ChainDetail, "no chain link was checked", name)
		assert.Contains(t, res.ChainDetail, "genesis", name)
		// --require-chain elevates a predecessor that is missing, not a genesis claim
		assert.Equal(t, ChainCaveat, run(t, n, b, Options{RequireChain: true}).ChainStatus, name)
	}

	// no signed root at all
	res := run(t, n, evidencetest.NewBundle(), Options{})
	assert.Equal(t, ChainCaveat, res.ChainStatus)
	assert.Contains(t, res.ChainDetail, "no signed roots")

	// one real link is enough for OK, whatever else claims genesis
	res = run(t, n, evidencetest.NewBundle(first, second, other), Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, ChainOK, res.ChainStatus)
	assert.Equal(t, "chain links verified", res.ChainDetail)
}

func TestRetentionFloor(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	mk := func(rp *notaryv1.RetentionPolicy) Result {
		b := n.BuildBatch(evidencetest.BatchOpts{NotaryTs: 1_900_000_000_000, Retention: rp},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB("r", "x"), Offset: 0})
		return run(t, n, evidencetest.NewBundle(b), Options{})
	}
	require.NotNil(t, mk(nil).FloorOK)
	assert.True(t, *mk(nil).FloorOK)
	assert.True(t, *mk(&notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RETAIN_ALL}).FloorOK)
	// relative P1D at now=2e12 ms puts the floor far after the 1.9e12 seal: authorized-absent
	rel := mk(&notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RELATIVE, Duration: "P1D"})
	require.NotNil(t, rel.FloorOK)
	assert.False(t, *rel.FloorOK)
	assert.Equal(t, 0, rel.ExitCode, "a passed floor is informational: the verified record stays verified")
	// an unspecified mode, or an unparseable duration, fails closed
	bad := mk(&notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_MODE_UNSPECIFIED})
	assert.Nil(t, bad.FloorOK)
	assert.Equal(t, 1, bad.ExitCode)
	assert.Nil(t, mk(&notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RELATIVE, Duration: "garbage"}).FloorOK)
}

// Two roots naming the same predecessor are a fork, which fails the chain even
// when the predecessor itself is not in the bundle.
func TestChainFork(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	first := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c1", "x"), Offset: 0})
	succ := func(id string, ts int64, off int64) *evidencetest.Batch {
		return n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB(id, "x"), Offset: off})
	}
	a := succ("c2", 1_900_000_001_000, 1)
	b := succ("c3", 1_900_000_002_000, 2)

	res := run(t, n, evidencetest.NewBundle(first, a, b), Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, ChainFailed, res.ChainStatus)
	assert.Contains(t, res.ChainDetail, "fork")

	// the predecessor is not embedded: still a fork, not merely a caveat
	res = run(t, n, evidencetest.NewBundle(a, b), Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, ChainFailed, res.ChainStatus)
	assert.Contains(t, res.ChainDetail, "fork")

	// a single successor is fine
	assert.Equal(t, 0, run(t, n, evidencetest.NewBundle(first, a), Options{}).ExitCode)
}

// forkRoot builds a root of partition p over the records at offsets, chained to a
// predecessor that is not in the bundle (so the per-link check has nothing to
// compare), or a genesis root when prev is "".
func forkRoot(n *evidencetest.Notary, p uint32, prev string, ts int64, ids []string, offsets []int64) *evidencetest.Batch {
	leaves := make([]evidencetest.Leaf, len(ids))
	for i := range ids {
		leaves[i] = evidencetest.Leaf{RecordPB: evidencetest.RecordPB(ids[i], "x"), Offset: offsets[i]}
	}
	opts := evidencetest.BatchOpts{Partition: p, NotaryTs: ts}
	if prev != "" {
		opts.PrevRootID, opts.PrevRootHash = prev, make([]byte, 48)
	}
	return n.BuildBatch(opts, leaves...)
}

// Only the first root of a partition may start a chain. A second root with no
// predecessor is a second genesis: the signer started the chain over, whether or
// not any predecessor is in the bundle and whatever --require-chain says.
func TestChainSecondGenesis(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	const t0 = int64(1_900_000_000_000)
	base := forkRoot(n, 0, "", t0, []string{"base-1", "base-2"}, []int64{800, 805})
	again := forkRoot(n, 0, "", t0+60_000, []string{"again-1"}, []int64{830})

	for name, opts := range map[string]Options{"default": {}, "require chain": {RequireChain: true}} {
		res := run(t, n, evidencetest.NewBundle(base, again), opts)
		assert.Equal(t, 1, res.ExitCode, name)
		assert.Equal(t, ChainFailed, res.ChainStatus, name)
		assert.Contains(t, res.ChainDetail, "chain fork detected", name)
		assert.Contains(t, res.ChainDetail, "2 roots have no predecessor", name)
	}

	// exactly one genesis, but a root that names an absent predecessor is older
	// than it: the genesis is not the earliest root of its partition
	older := forkRoot(n, 0, "some-earlier-root", t0-60_000, []string{"older-1"}, []int64{700})
	res := run(t, n, evidencetest.NewBundle(older, base), Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, ChainFailed, res.ChainStatus)
	assert.Contains(t, res.ChainDetail, "a second genesis")

	// controls: a genesis root is fine when it is the earliest, a genesis root in
	// each of two partitions is fine, and so is a window that starts after it
	later := forkRoot(n, 0, "some-later-root", t0+60_000, []string{"later-1"}, []int64{900})
	res = run(t, n, evidencetest.NewBundle(base, later), Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, ChainCaveat, res.ChainStatus)
	other := forkRoot(n, 1, "", t0+60_000, []string{"other-1"}, []int64{3})
	assert.Equal(t, 0, run(t, n, evidencetest.NewBundle(base, other), Options{}).ExitCode)
}

// The covered ranges of the roots that sealed records must not overlap: an offset
// belongs to exactly one root. The roots here share no sealed position, so only the
// range check sees it, and a predecessor that is not embedded gives the per-link
// check nothing to compare.
func TestChainOverlappingRanges(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	const t0 = int64(1_900_000_000_000)
	base := forkRoot(n, 0, "", t0, []string{"base-1", "base-2"}, []int64{800, 805})

	// [802, 802] lies inside [800, 805]; so does one that merely touches its end
	for name, off := range map[string]int64{"inside": 802, "touches the end": 805} {
		o := forkRoot(n, 0, "ghost", t0+60_000, []string{"overlap-" + name}, []int64{off})
		res := run(t, n, evidencetest.NewBundle(base, o), Options{})
		assert.Equal(t, 1, res.ExitCode, name)
		assert.Equal(t, ChainFailed, res.ChainStatus, name)
		assert.Contains(t, res.ChainDetail, "overlaps root", name)
		assert.Contains(t, res.ChainDetail, "(forked chain)", name)
	}

	// an overlap with the root that reaches furthest is found even when a shorter
	// root sorts between them
	short := forkRoot(n, 0, "ghost-a", t0+60_000, []string{"short-1"}, []int64{801})
	long := forkRoot(n, 0, "ghost-b", t0+120_000, []string{"long-1", "long-2"}, []int64{803, 804})
	res := run(t, n, evidencetest.NewBundle(base, short, long), Options{})
	assert.Equal(t, ChainFailed, res.ChainStatus)

	// controls: the next offset is not an overlap, nor is another partition's range
	next := forkRoot(n, 0, "ghost", t0+60_000, []string{"next-1"}, []int64{806})
	res = run(t, n, evidencetest.NewBundle(base, next), Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, ChainCaveat, res.ChainStatus)
	elsewhere := forkRoot(n, 1, "", t0+60_000, []string{"elsewhere-1"}, []int64{802})
	assert.Equal(t, 0, run(t, n, evidencetest.NewBundle(base, elsewhere), Options{}).ExitCode)
}

// A (partition, offset) is sealed into exactly one root. When two roots both hold
// it, the signed roots disagree about what the position contains, so every record
// at it is tampered, even a record whose leaf hash and content are identical in
// both.
func TestPositionSealedIntoTwoRootsIsTampered(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	const t0 = int64(1_900_000_000_000)
	base := forkRoot(n, 0, "", t0, []string{"base-1", "base-2"}, []int64{800, 805})

	for name, rec := range map[string]string{"a different record": "position-x", "the same record": "base-2"} {
		same := forkRoot(n, 0, "ghost", t0+60_000, []string{rec}, []int64{805})
		res := run(t, n, evidencetest.NewBundle(base, same), Options{})
		assert.Equal(t, 1, res.ExitCode, name)
		var atConflict, elsewhere int
		for _, r := range res.Records {
			if r.Offset == 805 {
				atConflict++
				assert.Equal(t, StatusTampered, r.Status, name)
				assert.Contains(t, r.Detail, "(partition 0, offset 805) is sealed into 2 different roots", name)
			} else {
				elsewhere++
				assert.Equal(t, StatusVerified, r.Status, name+": a record at another position keeps its verdict")
			}
		}
		assert.Equal(t, 2, atConflict, name)
		assert.Equal(t, 1, elsewhere, name)
	}

	// controls: the same offset in another partition is a different position, and a
	// record that already failed keeps its own failure
	other := forkRoot(n, 1, "", t0+60_000, []string{"other-1"}, []int64{805})
	res := run(t, n, evidencetest.NewBundle(base, other), Options{})
	assert.Equal(t, 0, res.ExitCode)

	bad := forkRoot(n, 0, "ghost", t0+60_000, []string{"position-y"}, []int64{805})
	b := evidencetest.NewBundle(base, bad)
	for _, r := range b.Records {
		if r.RecordId == "position-y" {
			r.RecordPb = append(append([]byte{}, r.RecordPb...), 0) // altered after sealing
		}
	}
	res = run(t, n, b, Options{})
	for _, r := range res.Records {
		if r.RecordID == "position-y" {
			assert.Equal(t, StatusTampered, r.Status)
			assert.Contains(t, r.Detail, "leaf hash mismatch", "its own failure is not replaced")
		}
	}
}

// A bundle is a window onto a longer chain. The service ships a mid-chain root's
// direct predecessor, whose own predecessor stays outside the bundle, so
// --require-chain must accept that open old end (a caveat, as without the flag)
// and fail only on a hole between bundled roots or a root nothing links to.
// These are the same cases the service's own verifier is tested with.
func TestRequireChainAcceptsAWindowButNotAGap(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	const t0 = int64(1_900_000_000_000)
	var chain []*evidencetest.Batch // r1 .. r5, each naming the one before
	for i := int64(1); i <= 5; i++ {
		o := evidencetest.BatchOpts{Partition: 0, NotaryTs: t0 + i*60_000}
		if i > 1 {
			p := chain[len(chain)-1]
			o.PrevRootID, o.PrevRootHash = p.RootID, p.Root.RootHash
		}
		chain = append(chain, n.BuildBatch(o, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("r"+string(rune('0'+i)), "x"), Offset: i * 10}))
	}
	_, r2, r3, r4, r5 := chain[0], chain[1], chain[2], chain[3], chain[4]

	for name, bs := range map[string][]*evidencetest.Batch{
		"two roots, the older one's predecessor absent":    {r2, r3},
		"three roots, the oldest one's predecessor absent": {r3, r4, r5},
	} {
		for _, rc := range []bool{false, true} {
			res := run(t, n, evidencetest.NewBundle(bs...), Options{RequireChain: rc})
			assert.Equal(t, 0, res.ExitCode, "%s, RequireChain=%v: %s", name, rc, res.ChainDetail)
			assert.Equal(t, ChainCaveat, res.ChainStatus, "%s, RequireChain=%v", name, rc)
		}
	}

	for name, c := range map[string]struct {
		bs   []*evidencetest.Batch
		want string
	}{
		"a lone root nothing links to":     {[]*evidencetest.Batch{r3}, "no bundled root links to it"},
		"a hole between two bundled roots": {[]*evidencetest.Batch{r2, r4}, "has a gap"},
		"a hole after a window":            {[]*evidencetest.Batch{r2, r3, r5}, "has a gap"},
	} {
		res := run(t, n, evidencetest.NewBundle(c.bs...), Options{RequireChain: true})
		assert.Equal(t, 1, res.ExitCode, name)
		assert.Equal(t, ChainFailed, res.ChainStatus, name)
		assert.Contains(t, res.ChainDetail, c.want, name)
		// the CLI renders this option name as --require-chain (output.go)
		assert.Contains(t, res.ChainDetail, "Options.RequireChain", "the detail names the option: "+name)
		// without the flag the same bundle is only a caveat
		assert.Equal(t, ChainCaveat, run(t, n, evidencetest.NewBundle(c.bs...), Options{}).ChainStatus, name)
	}

	// the genesis root counts as a start: genesis plus a root whose predecessor
	// is absent is a hole, not a window
	genesis := n.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: t0},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("g1", "x"), Offset: 1})
	later := n.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: t0 + 60_000, PrevRootID: "absent", PrevRootHash: make([]byte, 48)},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("g2", "x"), Offset: 9})
	res := run(t, n, evidencetest.NewBundle(genesis, later), Options{RequireChain: true})
	assert.Equal(t, ChainFailed, res.ChainStatus)
	assert.Contains(t, res.ChainDetail, "partition 1 has a gap")

	// partitions are judged on their own: a window in partition 0 does not excuse
	// a gap in partition 1, and a window in each is fine
	other := n.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: t0 + 120_000, PrevRootID: later.RootID, PrevRootHash: later.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("g3", "x"), Offset: 20})
	res = run(t, n, evidencetest.NewBundle(r2, r3, genesis, later), Options{RequireChain: true})
	assert.Equal(t, ChainFailed, res.ChainStatus)
	assert.Contains(t, res.ChainDetail, "partition 1 has a gap")
	res = run(t, n, evidencetest.NewBundle(r2, r3, later, other), Options{RequireChain: true})
	assert.Equal(t, 0, res.ExitCode, res.ChainDetail)
	assert.Equal(t, ChainCaveat, res.ChainStatus)
}

// A root signed by an unpinned key cannot be read, so the lone-root test is not
// applied while one is in the bundle (the exit 4 outcome reports it), and a root
// whose predecessor is that unpinned root is not counted as an open end.
func TestRequireChainWithAnUnpinnedRoot(t *testing.T) {
	retired := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	current := evidencetest.NewNotary(9, notaryv1.HashAlgorithm_SHA_384)
	const t0 = int64(1_900_000_000_000)
	old := retired.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: t0},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("old", "x"), Offset: 1})
	stray := current.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: t0 + 120_000, PrevRootID: "absent", PrevRootHash: make([]byte, 48)},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("stray", "x"), Offset: 30})

	// control: with every key pinned, a lone root nothing links to is a gap
	res := verifyWith(t, evidencetest.NewBundle(stray), keyring(t, retired, current), Options{RequireChain: true})
	assert.Equal(t, ChainFailed, res.ChainStatus)
	assert.Contains(t, res.ChainDetail, "no bundled root links to it")

	// with the retired key not pinned the same root is not judged: cannot verify, not tampering
	res = verifyWith(t, evidencetest.NewBundle(old, stray), keyring(t, current), Options{RequireChain: true})
	assert.Equal(t, ExitUnknownKey, res.ExitCode)
	assert.Equal(t, ChainCaveat, res.ChainStatus, res.ChainDetail)
}

// Rule 5 applies to every root in a set bundle, not only the oldest one the
// retention floor is computed from.
func TestRetentionPolicyOfANewerRootIsValidated(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	first := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c1", "x"), Offset: 0})
	mk := func(rp *notaryv1.RetentionPolicy) Result {
		second := n.BuildBatch(evidencetest.BatchOpts{
			Partition: 0, NotaryTs: 1_900_000_001_000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash, Retention: rp,
		}, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("c2", "x"), Offset: 1})
		return run(t, n, evidencetest.NewBundle(first, second), Options{})
	}

	ok := mk(&notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RETAIN_ALL})
	assert.Equal(t, 0, ok.ExitCode)
	require.NotNil(t, ok.FloorOK)

	for name, rp := range map[string]*notaryv1.RetentionPolicy{
		"unspecified mode":    {Mode: notaryv1.RetentionPolicy_MODE_UNSPECIFIED},
		"unparsable duration": {Mode: notaryv1.RetentionPolicy_RELATIVE, Duration: "garbage"},
	} {
		t.Run(name, func(t *testing.T) {
			res := mk(rp)
			assert.Equal(t, 1, res.ExitCode)
			assert.Nil(t, res.FloorOK)
		})
	}
}

// The root_id the notary signed into a root must be the id the bundle holds it
// under, not only equal to the id recomputed from its covered range.
func TestSignedRootIDMustMatchItsKey(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	b := n.BuildBatch(evidencetest.BatchOpts{
		NotaryTs: 1_900_000_000_000,
		Mutate:   func(r *notaryv1.SignedRoot) { r.RootId = "some-other-id" },
	}, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("r", "x"), Offset: 0})
	b.RootID = evidencetest.RootID(notaryv1.HashAlgorithm_SHA_384, 0, 0, 0, 1) // the id the range recomputes to

	res := run(t, n, evidencetest.NewBundle(b), Options{})
	assert.Equal(t, 1, res.ExitCode)
	require.Len(t, res.RootIDMismatches, 1)
	assert.Contains(t, res.RootIDMismatches[0], "signed root_id")
}

func TestRequestedIDs(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.RequestedIds = []string{"rec-a", "rec-b", "rec-c"}
	res := run(t, n, b, Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.True(t, res.RequestedPresent)
	assert.Equal(t, 3, res.RequestedCount)

	b.RequestedIds = []string{"rec-a", "rec-b", "rec-zzz"}
	res = run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, []string{"rec-zzz"}, res.MissingRequested)
	assert.Equal(t, []string{"rec-c"}, res.Unrequested)
}

func TestDigestLengthsFollowTheAlgorithm(t *testing.T) {
	n384, err := DigestLen(notaryv1.HashAlgorithm_SHA_384)
	require.NoError(t, err)
	n256, err := DigestLen(notaryv1.HashAlgorithm_SHA_256)
	require.NoError(t, err)
	assert.Equal(t, 48, n384)
	assert.Equal(t, 32, n256)
	_, err = DigestLen(notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED)
	assert.Error(t, err)
	_, err = Digest(notaryv1.HashAlgorithm(9), nil)
	assert.Error(t, err)
	// a root_hash of the wrong length for its alg is rejected
	n, _, _ := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b := n.BuildBatch(evidencetest.BatchOpts{NotaryTs: 1_900_000_000_000, Mutate: func(r *notaryv1.SignedRoot) { r.RootHash = r.RootHash[:32] }},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("r", "x"), Offset: 0})
	res := run(t, n, evidencetest.NewBundle(b), Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.NotEmpty(t, res.RootFailures)
}

func TestKeyring(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	id, err := KeyID(n.Pub)
	require.NoError(t, err)
	assert.Equal(t, n.KeyID, id)
	assert.Len(t, id, 16)
	_, err = NewKeyring()
	assert.Error(t, err)
	_, err = NewKeyring("not a key")
	assert.Error(t, err)
	var nilRing *Keyring
	assert.Empty(t, nilRing.IDs())
	_, err = VerifyBundle(&notaryv1.VerificationBundle{}, nil, 0, Options{})
	assert.Error(t, err)
}
