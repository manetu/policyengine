//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Tail recovery (immudbRootStream.fillTail) walks back from the anchor head when
// the discovery index lost the tail. The head is an unauthenticated, mutable
// object, so only an authentic one may start a walk, and "authentic" has to mean
// exactly what it means to the scan (headAuthDetail: the signature under the pinned
// keys AND the clock checks). The scan hands that decision to the anchor client
// through the context, so the client holds no second copy of the keys or the clock;
// before, it verified the signature only, against a separate HeadKey setting that
// only the CLI filled in, and an unset one silently disabled recovery.

// tailGap builds the A -> B chain where B, the tail the head names, is missing from
// the discovery index, with the head stored as `head`. It returns the server and
// the two root ids.
func tailGap(t *testing.T, kp testKeyPair, head func(idB string) []byte) (*httptest.Server, string, string) {
	t.Helper()
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	kv := map[string]string{
		idA:             rootJSON(t, rootA),
		idB:             rootJSON(t, rootB),
		latestPtrKey(0): string(head(idB)),
	}
	srv := newFakeImmudbChainWalkServer(t, kv, []windowRow{{notaryTsTo: 100, rootID: idA}})
	t.Cleanup(srv.Close)
	return srv, idA, idB
}

func genuineHead(kp testKeyPair) func(string) []byte {
	return func(idB string) []byte {
		return kp.signedHead(0, AnchorPointer{RootID: idB, ToSeq: 1, NotaryTsTo: 200}).Envelope
	}
}

func rootIDs(rs []EnumeratedRoot) []string {
	ids := make([]string, len(rs))
	for i, r := range rs {
		ids[i] = r.RootID
	}
	return ids
}

func TestTailRecoveryRequiresTheScansHeadAuthDecision(t *testing.T) {
	kp := genTestKeyPair(t)

	t.Run("an authentic head recovers the tail the index lost", func(t *testing.T) {
		srv, idA, idB := tailGap(t, kp, genuineHead(kp))
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA, idB}, rootIDs(got))
	})

	t.Run("no decision in the context means no head is trusted, so no walk starts", func(t *testing.T) {
		// The client used outside a Scan has nothing to authenticate a head with. It
		// must fail closed (and say nothing wrong): enumeration returns only what the
		// index lists. The scan's tail and trailing-edge checks still report the
		// withheld root.
		srv, idA, _ := tailGap(t, kp, genuineHead(kp))
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, context.Background(), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA}, rootIDs(got))
	})

	t.Run("a head whose key_id was relabelled to a pinned one does not start a walk", func(t *testing.T) {
		other := genTestKeyPair(t)
		srv, idA, _ := tailGap(t, kp, func(idB string) []byte {
			// Signed by an unpinned key, but labelled with the pinned key's id.
			return other.n.EnvelopeWith(verify.HeadPayloadType,
				mustMarshal(other.headProto(0, AnchorPointer{RootID: idB, ToSeq: 1, NotaryTsTo: 200}, func(h *notaryv1.SignedHead) { h.KeyId = kp.keyID() })),
				notaryv1.SignatureAlgorithm_ML_DSA_87, kp.keyID())
		})
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA}, rootIDs(got))
	})

	t.Run("a head signed by another key does not start a walk", func(t *testing.T) {
		other := genTestKeyPair(t)
		srv, idA, _ := tailGap(t, kp, genuineHead(other))
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA}, rootIDs(got))
	})

	t.Run("an unsigned head does not start a walk", func(t *testing.T) {
		srv, idA, _ := tailGap(t, kp, func(idB string) []byte {
			return unsignedHeadEnvelope(kp.headProto(0, AnchorPointer{RootID: idB, ToSeq: 1, NotaryTsTo: 200}))
		})
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA}, rootIDs(got))
	})

	t.Run("a head with an edited payload (stale signature) does not start a walk", func(t *testing.T) {
		srv, idA, _ := tailGap(t, kp, func(idB string) []byte {
			// The payload is edited after signing; the signature is left as it was.
			var env notaryv1.SignedEnvelope
			require.NoError(t, proto.Unmarshal(genuineHead(kp)(idB), &env))
			var h notaryv1.SignedHead
			require.NoError(t, proto.Unmarshal(env.Payload, &h))
			h.ToSeq = 99
			env.Payload = mustMarshal(&h)
			return mustMarshal(&env)
		})
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA}, rootIDs(got))
	})
}

// A head the notary really signed, but with a head_ts far ahead of the verifier's
// clock, is something the scan reports as an anchor-head finding and refuses to
// trust. Tail recovery applies the same clock checks, so it does not walk from
// such a head either.
func TestTailRecoveryAppliesTheScansClockChecks(t *testing.T) {
	kp := genTestKeyPair(t)
	future := func(idB string) []byte {
		return kp.signedHead(0, AnchorPointer{RootID: idB, ToSeq: 1, NotaryTsTo: 200, HeadTs: 10 * int64(time.Hour/time.Millisecond)}).Envelope
	}

	t.Run("a validly signed but future-dated head does not start a walk", func(t *testing.T) {
		srv, idA, _ := tailGap(t, kp, future)
		now := int64(time.Hour / time.Millisecond) // the head is 9h ahead of this clock
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtxAt(context.Background(), kp, now), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA}, rootIDs(got), "recovery refused the head")
	})

	t.Run("the same head is trusted once the verifier's clock has reached it", func(t *testing.T) {
		srv, idA, idB := tailGap(t, kp, future)
		now := 10 * int64(time.Hour/time.Millisecond)
		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtxAt(context.Background(), kp, now), 0, 0, 1000)
		require.NoError(t, err)
		assert.Equal(t, []string{idA, idB}, rootIDs(got), "so the refusal above was the clock, not something else")
	})
}

// ctxCapturingAnchor records the context Scan passes to EnumerateRootsInWindow.
type ctxCapturingAnchor struct {
	*fakeAnchorClient
	got context.Context
}

func (c *ctxCapturingAnchor) EnumerateRootsInWindow(ctx context.Context, partition int, fromTS, toTS int64) (RootIterator, error) {
	c.got = ctx
	return c.fakeAnchorClient.EnumerateRootsInWindow(ctx, partition, fromTS, toTS)
}

// The wiring itself: a Scan supplies the head authenticity decision, built from
// ITS OWN config (the pinned key and the trusted clock), with nothing set on the
// anchor client.
func TestScanSuppliesItsHeadAuthDecisionToTheAnchor(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	capture := &ctxCapturingAnchor{fakeAnchorClient: anchor}
	cfg := ckConfig(kp, capture, ns, nil)
	cfg.TrustedNowMs = 1_000_000
	_, err := Scan(context.Background(), cfg)
	require.NoError(t, err)

	decide := headAuthFrom(capture.got)
	require.NotNil(t, decide, "Scan must hand the anchor client its head authenticity decision")

	genuine := kp.signedHead(0, AnchorPointer{RootID: "r", ToSeq: 1, NotaryTsTo: 5000})
	assert.Equal(t, "", decide(genuine), "a head signed by the scan's pinned key is trusted")

	forged := genTestKeyPair(t).signedHead(0, AnchorPointer{RootID: "r", ToSeq: 1, NotaryTsTo: 5000})
	assert.NotEqual(t, "", decide(forged), "a head signed by another key is not")

	ahead := kp.signedHead(0, AnchorPointer{RootID: "r", ToSeq: 1, NotaryTsTo: 5000, HeadTs: 1_000_000 + 6*int64(time.Minute/time.Millisecond)})
	assert.Contains(t, decide(ahead), "future-dated", "the scan's own trusted clock decides, not the client's")
}

// An AnchorClient is an exported interface, so the pointer it returns is only
// trustworthy where it is the one the signature covers: a genuinely signed head
// whose decoded fields differ from its payload is not authentic.
func TestHeadAuthDetailRejectsPointerFieldsThatDifferFromTheSignedPayload(t *testing.T) {
	kp := genTestKeyPair(t)
	cfg := Config{NotaryPubKey: kp.ring, TrustedNowMs: 1000}
	genuine := func() *AnchorPointer {
		return kp.signedHead(0, AnchorPointer{RootID: "root-1", ToSeq: 4, NotaryTsTo: 900, HeadTs: 900})
	}
	require.Empty(t, headAuthDetail(cfg, genuine()))

	for name, mutate := range map[string]func(*AnchorPointer){
		"root_id":      func(p *AnchorPointer) { p.RootID = "root-0" },
		"root_hash":    func(p *AnchorPointer) { p.RootHash = []byte("other") },
		"to_seq":       func(p *AnchorPointer) { p.ToSeq = 1 },
		"notary_ts_to": func(p *AnchorPointer) { p.NotaryTsTo = 800 },
		"head_ts":      func(p *AnchorPointer) { p.HeadTs = 950 },
		"hash_alg":     func(p *AnchorPointer) { p.HashAlg = notaryv1.HashAlgorithm_SHA_256 },
	} {
		t.Run(name, func(t *testing.T) {
			p := genuine()
			mutate(p)
			assert.Contains(t, headAuthDetail(cfg, p), "differs from the payload the signature covers")
		})
	}
}
