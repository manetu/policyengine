//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Tests for the signed head: signature, clock sanity and freshness
// (spec "Signed head", verification checks 1-4).

const day = int64(24 * time.Hour / time.Millisecond)

// tipChain is historicalChain with the true tip r4 (ts 4000) as the head, no
// later root, and the window covering everything. The head is as fresh as its
// root unless a test says otherwise.
func tipChain(t *testing.T) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	kp, anchor, ns := historicalChain(t)
	delete(anchor.extraRoots, "root-later")
	headAt(t, anchor, 3)
	return kp, anchor, ns
}

func runAt(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer, nowMs int64, maxAge time.Duration) Result {
	t.Helper()
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 5000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		TrustedNowMs: nowMs, MaxHeadAge: maxAge,
	})
	require.NoError(t, err)
	return res
}

func TestSignedHeadFreshCleanScanReportsHeadAge(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	res := runAt(t, kp, anchor, ns, 4000+60_000, 0)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	require.Len(t, res.Partitions, 1)
	require.NotNil(t, res.Partitions[0].HeadAgeMs)
	assert.Equal(t, int64(60_000), *res.Partitions[0].HeadAgeMs)
}

// A pointer rolled back to an older, genuinely signed head hides the tail
// (r4 here), but its old head_ts makes the rollback a finding once it is older
// than --max-head-age.
func TestSignedHeadRollbackBeyondMaxHeadAgeIsStaleHead(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	headAt(t, anchor, 2) // r3, signed when r3 was the tip (head_ts 3000)
	anchor.indexHidden["r4"] = true
	res := runAt(t, kp, anchor, ns, 3000+day+1, 0)
	assert.Equal(t, 2, res.ExitCode)
	stale := findingsOfKind(res, KindStaleHead)
	require.Len(t, stale, 1, "%+v", res.Findings)
	assert.Equal(t, "r3", stale[0].RootID)
	assert.Contains(t, stale[0].Detail, "--max-head-age")
}

// The documented residual: a rollback no older than --max-head-age is accepted.
func TestSignedHeadRollbackWithinMaxHeadAgeIsAccepted(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	headAt(t, anchor, 2)
	anchor.indexHidden["r4"] = true
	res := runAt(t, kp, anchor, ns, 3000+day, 0) // exactly at the bound: not older than it
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	res = runAt(t, kp, anchor, ns, 3000+day+1, time.Duration(day+2)*time.Millisecond)
	assert.Equal(t, 0, res.ExitCode, "an explicitly widened bound accepts it: %+v", res.Findings)
}

// A stale head is authentic, so it still drives the tail check: roots withheld
// behind it are reported alongside the staleness.
func TestSignedHeadStaleHeadStillUsedForTailCheck(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	anchor.indexHidden["r4"] = true // head names r4; the listing ends at r3
	res := runAt(t, kp, anchor, ns, 4000+day+1, 0)
	assert.Equal(t, 2, res.ExitCode)
	assert.True(t, hasKind(res, KindStaleHead), "%+v", res.Findings)
	assert.True(t, hasKind(res, KindTailTruncation), "%+v", res.Findings)
	assert.False(t, hasKind(res, KindAnchorHead), "%+v", res.Findings)
}

func TestSignedHeadMaxHeadAgeDisabledNotesAndNoFinding(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	res := runAt(t, kp, anchor, ns, 4000+365*day, NoHeadAgeLimit)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	var noted bool
	for _, n := range res.Notes {
		noted = noted || strings.Contains(n, "head freshness was not checked")
	}
	assert.True(t, noted, "notes: %v", res.Notes)
	// ...and an enabled bound carries no such note.
	res = runAt(t, kp, anchor, ns, 4000+60_000, 0)
	for _, n := range res.Notes {
		assert.NotContains(t, n, "head freshness was not checked")
	}
}

// tipHead is the r4 tip's head, as the notary would sign it, ready to be edited.
func tipHead(kp testKeyPair, anchor *fakeAnchorClient, mutate ...func(*notaryv1.SignedHead)) *notaryv1.SignedHead {
	return kp.headProto(0, AnchorPointer{RootID: "r4", ToSeq: 7, NotaryTsTo: 4000, HeadTs: 4000, RootHash: rootHashOf(anchor.windows[0][3])}, mutate...)
}

// setHeadEnvelope installs env as partition 0's stored head pointer.
func setHeadEnvelope(anchor *fakeAnchorClient, env []byte) {
	anchor.heads[0] = headFromEnvelope(0, env)
}

func TestSignedHeadFlawsAreAnchorHeadFindings(t *testing.T) {
	cases := map[string]struct {
		build      func(kp, other testKeyPair, anchor *fakeAnchorClient) []byte
		wantDetail string
	}{
		"unsigned": {func(kp, _ testKeyPair, a *fakeAnchorClient) []byte {
			return unsignedHeadEnvelope(tipHead(kp, a))
		}, "signature-count"},
		"signature with no key id": {func(kp, _ testKeyPair, a *fakeAnchorClient) []byte {
			return kp.n.EnvelopeWith(verify.HeadPayloadType, mustMarshal(tipHead(kp, a)), notaryv1.SignatureAlgorithm_ML_DSA_87, "")
		}, "unpinned-key-id"},
		"forged by an unpinned key": {func(_, other testKeyPair, a *fakeAnchorClient) []byte {
			return other.n.SignHead(tipHead(other, a))
		}, "unpinned-key-id"},
		"relabelled key id": {func(kp, other testKeyPair, a *fakeAnchorClient) []byte {
			return other.n.EnvelopeWith(verify.HeadPayloadType, mustMarshal(tipHead(kp, a)), notaryv1.SignatureAlgorithm_ML_DSA_87, kp.keyID())
		}, "bad-signature"},
		"payload key id differs from the envelope's": {func(kp, other testKeyPair, a *fakeAnchorClient) []byte {
			return kp.n.SignHead(tipHead(kp, a, func(h *notaryv1.SignedHead) { h.KeyId = other.keyID() }))
		}, "key-id-mismatch"},
		"tampered after signing": {func(kp, _ testKeyPair, a *fakeAnchorClient) []byte {
			var env notaryv1.SignedEnvelope
			if err := proto.Unmarshal(kp.n.SignHead(tipHead(kp, a)), &env); err != nil {
				panic(err)
			}
			env.Payload = mustMarshal(tipHead(kp, a, func(h *notaryv1.SignedHead) { h.ToSeq = 99 }))
			return mustMarshal(&env)
		}, "bad-signature"},
		"unspecified hash_alg": {func(kp, _ testKeyPair, a *fakeAnchorClient) []byte {
			return kp.signHeadRaw(tipHead(kp, a, func(h *notaryv1.SignedHead) { h.HashAlg = notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED }))
		}, "unsupported-hash-alg"},
		"unknown format_version": {func(kp, _ testKeyPair, a *fakeAnchorClient) []byte {
			return kp.n.SignHead(tipHead(kp, a, func(h *notaryv1.SignedHead) { h.FormatVersion = 3 }))
		}, "unknown-format-version"},
		"future-dated head_ts": {func(kp, _ testKeyPair, a *fakeAnchorClient) []byte {
			return kp.n.SignHead(tipHead(kp, a, func(h *notaryv1.SignedHead) { h.HeadTs = 4000 + 6*60_000 + 60_000 })) // > now + 5 min; now is 4000+60s
		}, "future-dated"},
		"head_ts before its root": {func(kp, _ testKeyPair, a *fakeAnchorClient) []byte {
			return kp.n.SignHead(tipHead(kp, a, func(h *notaryv1.SignedHead) { h.NotaryTsTo = 4000 + 10*60_000; h.HeadTs = 4000 }))
		}, "before the tip root"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			kp, anchor, ns := tipChain(t)
			setHeadEnvelope(anchor, tc.build(kp, genTestKeyPair(t), anchor))
			res := runAt(t, kp, anchor, ns, 4000+60_000, 0)
			assert.Equal(t, 2, res.ExitCode, "%+v", res.Findings)
			hf := findingsOfKind(res, KindAnchorHead)
			require.NotEmpty(t, hf, "%+v", res.Findings)
			assert.Contains(t, hf[0].Detail, tc.wantDetail)
			// An unusable head is reported once and never drives the tail check
			// or an idle verdict.
			assert.False(t, res.Partitions[0].Idle)
			assert.Nil(t, res.Partitions[0].HeadAgeMs)
		})
	}
}

func TestSignedHeadRootHashMismatchIsAnchorHeadFinding(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	setHeadEnvelope(anchor, kp.n.SignHead(tipHead(kp, anchor, func(h *notaryv1.SignedHead) { h.RootHash = kp.digest([]byte("different")) })))
	res := runAt(t, kp, anchor, ns, 4000+60_000, 0)
	hf := findingsOfKind(res, KindAnchorHead)
	require.Len(t, hf, 1, "%+v", res.Findings)
	assert.Contains(t, hf[0].Detail, "root_hash")
}

// A head signed under another (supported) hash algorithm than the root it names
// is a mismatch between the two signed objects.
func TestSignedHeadHashAlgDisagreeingWithItsRootIsAnchorHeadFinding(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	setHeadEnvelope(anchor, kp.signHeadRaw(tipHead(kp, anchor, func(h *notaryv1.SignedHead) { h.HashAlg = notaryv1.HashAlgorithm_SHA_256 })))
	res := runAt(t, kp, anchor, ns, 4000+60_000, 0)
	hf := findingsOfKind(res, KindAnchorHead)
	require.Len(t, hf, 1, "%+v", res.Findings)
	assert.Contains(t, hf[0].Detail, "hash_alg")
}

// A head carrying a field this reader does not know is still authentic when its
// signature covers it, and still drives the checks.
func TestSignedHeadWithUnknownFieldIsAccepted(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	payload := protowire.AppendVarint(protowire.AppendTag(mustMarshal(tipHead(kp, anchor)), 77, protowire.VarintType), 1)
	setHeadEnvelope(anchor, kp.n.Envelope(verify.HeadPayloadType, payload))
	res := runAt(t, kp, anchor, ns, 4000+60_000, 0)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	require.NotNil(t, res.Partitions[0].HeadAgeMs)
}

// A partition that anchored nothing in the window is idle only if its head
// verifies; a forged head must not confirm it.
func TestSignedHeadIdlePartitionNeedsVerifiedHead(t *testing.T) {
	idle := func(build func(kp testKeyPair, anchor *fakeAnchorClient) []byte) Result {
		kp, anchor, ns := tipChain(t)
		setHeadEnvelope(anchor, build(kp, anchor))
		r, err := Scan(context.Background(), Config{
			Partitions: []int{0}, FromTS: 10_000, ToTS: 20_000, // after every root
			Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
			TrustedNowMs: 4000 + 60_000,
		})
		require.NoError(t, err)
		return r
	}
	ok := idle(func(kp testKeyPair, a *fakeAnchorClient) []byte { return kp.n.SignHead(tipHead(kp, a)) })
	assert.Equal(t, 0, ok.ExitCode, "%+v", ok.Findings)
	assert.True(t, ok.Partitions[0].Idle)

	forged := idle(func(kp testKeyPair, a *fakeAnchorClient) []byte { return unsignedHeadEnvelope(tipHead(kp, a)) })
	assert.Equal(t, 2, forged.ExitCode)
	assert.False(t, forged.Partitions[0].Idle)
	assert.True(t, hasKind(forged, KindAnchorHead), "%+v", forged.Findings)
}

// All-partitions mode reads the partition count through partition 0's head,
// which must verify: otherwise the scan fails (exit 3), as for a missing head.
func TestSignedHeadAllPartitionsRequiresVerifiedPartitionZeroHead(t *testing.T) {
	kp, anchor, ns := tipChain(t)
	setHeadEnvelope(anchor, unsignedHeadEnvelope(tipHead(kp, anchor)))
	_, err := Scan(context.Background(), Config{
		AllPartitions: true, FromTS: 0, ToTS: 5000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring, TrustedNowMs: 4000 + 60_000,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not authentic")
}

func TestSignedHeadCheckpointCarriesHeadTs(t *testing.T) {
	var ps partitionScan
	ps.head = &AnchorPointer{RootID: "r", ToSeq: 1, NotaryTsTo: 2, HeadTs: 3}
	pc := ps.checkpointState(true)
	require.NotNil(t, pc.Head)
	assert.Equal(t, int64(3), pc.Head.HeadTs)
}
