//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func mustMarshal(m proto.Message) []byte {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// malformedHeadBodies are bodies the structural signed-head parser must reject
// identically on both backends (partition 0). Keys are test names.
func malformedHeadBodies(t *testing.T) map[string]string {
	t.Helper()
	kp := genTestKeyPair(t)
	base := AnchorPointer{RootID: "root-old", ToSeq: 7, NotaryTsTo: 5000}
	signed := func(mutate func(*notaryv1.SignedHead)) string {
		return string(kp.n.SignHead(kp.headProto(0, base, mutate)))
	}
	return map[string]string{
		"not-an-envelope":     string([]byte{0xff, 0xff, 0xff}),
		"bare-string":         "root-old",
		"empty":               "",
		"root-as-head":        string(kp.signRoot(&notaryv1.SignedRoot{RootId: "r", RootHash: kp.placeholder(), TreeSize: 1}).Envelope),
		"wrong-payload-type":  string(kp.n.Envelope("application/vnd.manetu.notary.other.v1", mustMarshal(kp.headProto(0, base)))),
		"undecodable-payload": string(kp.n.Envelope(verify.HeadPayloadType, []byte{0xff, 0xff})),
		"zero-notary-ts-to":   signed(func(h *notaryv1.SignedHead) { h.NotaryTsTo = 0 }),
		"negative-notary-ts":  signed(func(h *notaryv1.SignedHead) { h.NotaryTsTo = -5 }),
		"negative-head-ts":    signed(func(h *notaryv1.SignedHead) { h.HeadTs = -1 }),
		"zero-head-ts":        signed(func(h *notaryv1.SignedHead) { h.HeadTs = 0 }),
		"missing-root-id":     signed(func(h *notaryv1.SignedHead) { h.RootId = "" }),
		"empty-root-hash":     signed(func(h *notaryv1.SignedHead) { h.RootHash = nil }),
		"other-partition":     signed(func(h *notaryv1.SignedHead) { h.Partition = 1 }),
		"to-seq-out-of-range": signed(func(h *notaryv1.SignedHead) { h.ToSeq = math.MaxInt64 + 1 }),
	}
}

// The tip of a never-sealed partition is its genesis heartbeat, so the head
// copies its to_seq of 2^64-1, which the parser reads as offset -1.
func TestParseSignedHeadAcceptsNeverSealedTip(t *testing.T) {
	kp := genTestKeyPair(t)
	env := kp.n.SignHead(kp.headProto(0, AnchorPointer{RootID: "r", ToSeq: -1, NotaryTsTo: 5000, HeadTs: 6000}))
	h, err := parseSignedHead(0, "test", env)
	require.NoError(t, err)
	assert.Equal(t, int64(-1), h.ToSeq)
	assert.Empty(t, headAuthDetail(Config{NotaryPubKey: kp.ring, TrustedNowMs: 7000}, h), "the sentinel must round-trip through the signature check")
}

func TestParseSignedHeadAcceptsAnchoredHead(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp := genTestKeyPairAlg(t, alg)
			root := kp.digest([]byte("tip"))
			env := kp.n.SignHead(kp.headProto(2, AnchorPointer{RootID: "r", RootHash: root, ToSeq: 9, NotaryTsTo: 5000, HeadTs: 6000}))
			h, err := parseSignedHead(2, "test", env)
			require.NoError(t, err)
			assert.Equal(t, AnchorPointer{RootID: "r", RootHash: root, HashAlg: alg, ToSeq: 9, NotaryTsTo: 5000, HeadTs: 6000, Envelope: env}, *h)
			assert.Empty(t, headAuthDetail(Config{NotaryPubKey: kp.ring, TrustedNowMs: 7000}, h))
		})
	}
}

func TestParseSignedHeadRejectsMalformed(t *testing.T) {
	for name, body := range malformedHeadBodies(t) {
		t.Run(name, func(t *testing.T) {
			h, err := parseSignedHead(0, "test", []byte(body))
			assert.Nil(t, h)
			var malformed *MalformedHeadError
			require.ErrorAs(t, err, &malformed)
		})
	}
}

// Unknown fields are tolerated (protobuf forward compatibility), in the head
// payload and in the envelope; a signature over such a payload still verifies.
func TestParseSignedHeadToleratesUnknownFields(t *testing.T) {
	kp := genTestKeyPair(t)
	payload := mustMarshal(kp.headProto(0, AnchorPointer{RootID: "r", ToSeq: 1, NotaryTsTo: 5, HeadTs: 5}))
	payload = protowire.AppendVarint(protowire.AppendTag(payload, 99, protowire.VarintType), 12345)
	payload = protowire.AppendString(protowire.AppendTag(payload, 100, protowire.BytesType), "future")
	env := kp.n.Envelope(verify.HeadPayloadType, payload)

	h, err := parseSignedHead(0, "test", env)
	require.NoError(t, err)
	assert.Equal(t, "r", h.RootID)
	assert.Empty(t, headAuthDetail(Config{NotaryPubKey: kp.ring, TrustedNowMs: 1000}, h), "the signature covers the unknown fields too")
}

// A head that is structurally sound but not authentic parses, so the
// authenticity check can name what is wrong.
func TestHeadAuthDetailNamesWhatIsWrong(t *testing.T) {
	kp := genTestKeyPair(t)
	other := genTestKeyPair(t)
	base := AnchorPointer{RootID: "r", ToSeq: 1, NotaryTsTo: 5, HeadTs: 5}
	mk := func(env []byte) *AnchorPointer {
		h, err := parseSignedHead(0, "test", env)
		require.NoError(t, err, "the head must parse so the check can name the problem")
		return h
	}
	flipSig := func() []byte {
		var e notaryv1.SignedEnvelope
		require.NoError(t, proto.Unmarshal(kp.n.SignHead(kp.headProto(0, base)), &e))
		e.Signatures[0].Sig[0] ^= 0xff
		return mustMarshal(&e)
	}
	cases := map[string]struct {
		env  []byte
		want string
	}{
		"bad signature":     {flipSig(), "bad-signature"},
		"unsigned":          {unsignedHeadEnvelope(kp.headProto(0, base)), "signature-count"},
		"unpinned key":      {other.n.SignHead(other.headProto(0, base)), "unpinned-key-id"},
		"relabelled key_id": {kp.n.EnvelopeWith(verify.HeadPayloadType, mustMarshal(kp.headProto(0, base)), notaryv1.SignatureAlgorithm_ML_DSA_87, other.keyID()), "unpinned-key-id"},
		"payload key_id differs from the envelope's": {
			kp.n.SignHead(kp.headProto(0, base, func(h *notaryv1.SignedHead) { h.KeyId = other.keyID() })), "key-id-mismatch"},
		"unspecified hash_alg": {kp.signHeadRaw(kp.headProto(0, base, func(h *notaryv1.SignedHead) {
			h.HashAlg = notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED
		})), "unsupported-hash-alg"},
		"unknown format_version": {kp.n.SignHead(kp.headProto(0, base, func(h *notaryv1.SignedHead) { h.FormatVersion = 3 })), "unknown-format-version"},
		"unspecified signature alg": {kp.n.EnvelopeWith(verify.HeadPayloadType, mustMarshal(kp.headProto(0, base)),
			notaryv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED, kp.keyID()), "unspecified-enum"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			d := headAuthDetail(Config{NotaryPubKey: kp.ring, TrustedNowMs: 1000}, mk(tc.env))
			assert.Contains(t, d, tc.want)
		})
	}
}
