//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// edgeAnchor is a fakeAnchorClient whose root fetches, proof verification and
// first-root lookup are scripted per call, so the edge checks can be driven
// into each of their error and mismatch branches directly.
type edgeAnchor struct {
	*fakeAnchorClient
	roots     map[string]*EnumeratedRoot
	fetchErr  map[string]error
	verifyErr error
	proofs    map[string]AnchorProofResult
	firstErr  error
	first     *EnumeratedRoot
}

func (a *edgeAnchor) FetchRoot(_ context.Context, _ int, id string) (*EnumeratedRoot, error) {
	if err := a.fetchErr[id]; err != nil {
		return nil, err
	}
	return a.roots[id], nil
}

func (a *edgeAnchor) VerifyAnchorProof(_ context.Context, r EnumeratedRoot, _ interface{}) (AnchorProofResult, error) {
	if a.verifyErr != nil {
		return AnchorProofResult{}, a.verifyErr
	}
	if p, ok := a.proofs[r.RootID]; ok {
		return p, nil
	}
	return AnchorProofResult{OK: true}, nil
}

func (a *edgeAnchor) FirstRootAtOrAfter(context.Context, int, int64) (*EnumeratedRoot, error) {
	return a.first, a.firstErr
}

// edgeChain builds n chained roots "e1".."en" with notary_ts_to 1000, 2000, ...
func edgeChain(t *testing.T, n int) (testKeyPair, []EnumeratedRoot, *edgeAnchor) {
	t.Helper()
	kp := genTestKeyPair(t)
	a := &edgeAnchor{
		fakeAnchorClient: newFakeAnchorClient(),
		roots:            map[string]*EnumeratedRoot{},
		fetchErr:         map[string]error{},
		proofs:           map[string]AnchorProofResult{},
	}
	var out []EnumeratedRoot
	var prevID string
	var prevHash []byte
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("e%d", i+1)
		b := buildBatch(t, kp, 0, 1, int64(i*2), 2, int64(1000*(i+1)), prevID, prevHash)
		r := rootAs(id, b.root)
		out = append(out, r)
		r2 := r
		a.roots[id] = &r2
		prevID, prevHash = id, b.root.hash()
	}
	return kp, out, a
}

// freshAnchor is an edgeAnchor serving exactly roots.
func freshAnchor(roots []EnumeratedRoot) *edgeAnchor {
	a := &edgeAnchor{
		fakeAnchorClient: newFakeAnchorClient(),
		roots:            map[string]*EnumeratedRoot{},
		fetchErr:         map[string]error{},
		proofs:           map[string]AnchorProofResult{},
	}
	for _, r := range roots {
		a.put(r)
	}
	return a
}

func (a *edgeAnchor) put(r EnumeratedRoot) { a.roots[r.RootID] = &r }

func TestCheckLeadingEdgeBranches(t *testing.T) {
	ctx := context.Background()
	kp, roots, base := edgeChain(t, 3)
	first := roots[1] // predecessor e1 at ts 1000
	cfg := func(a AnchorClient) Config {
		return Config{FromTS: 1500, ToTS: 100000, Anchor: a, NotaryPubKey: kp.ring}
	}

	t.Run("genesis", func(t *testing.T) {
		f, note, err := checkLeadingEdge(ctx, cfg(base), 0, roots[0])
		require.NoError(t, err)
		assert.Empty(t, f)
		assert.Contains(t, note, "genesis")
	})
	t.Run("healthy", func(t *testing.T) {
		f, note, err := checkLeadingEdge(ctx, cfg(base), 0, first)
		require.NoError(t, err)
		assert.Empty(t, f)
		assert.Contains(t, note, "leading edge verified")
	})

	errCases := []struct {
		name string
		err  error
		kind FindingKind
	}{
		{"ambiguous", ErrAmbiguousRoot, KindChain},
		{"malformed", ErrMalformedRootKey, KindListingMismatch},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			a := freshAnchor(roots)
			a.fetchErr["e1"] = tc.err
			f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
			require.NoError(t, err)
			require.Len(t, f, 1)
			assert.Equal(t, tc.kind, f[0].Kind)
		})
	}
	t.Run("fetch failure is an error", func(t *testing.T) {
		a := freshAnchor(roots)
		a.fetchErr["e1"] = errors.New("boom")
		_, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.ErrorContains(t, err, "boom")
	})
	t.Run("predecessor missing", func(t *testing.T) {
		a := freshAnchor(roots)
		delete(a.roots, "e1")
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Contains(t, f[0].Detail, "does not exist")
	})
	t.Run("predecessor unsigned", func(t *testing.T) {
		a := freshAnchor(roots)
		a.put(editedUnsigned(roots[0], func(r *notaryv1.SignedRoot) { r.TreeSize = 99 }))
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Equal(t, KindRootSignature, f[0].Kind)
	})
	t.Run("predecessor key timestamp mismatch", func(t *testing.T) {
		a := freshAnchor(roots)
		p := roots[0]
		p.HasKeyTS, p.KeyTS = true, 7
		a.put(p)
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Equal(t, KindListingMismatch, f[0].Kind)
	})
	t.Run("proof verification error", func(t *testing.T) {
		a := freshAnchor(roots)
		a.verifyErr = errors.New("proof backend down")
		_, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.ErrorContains(t, err, "proof backend down")
	})
	t.Run("proof not ok", func(t *testing.T) {
		a := freshAnchor(roots)
		a.proofs["e1"] = AnchorProofResult{OK: false, Detail: "bad proof"}
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Equal(t, KindAnchorProof, f[0].Kind)
	})
	t.Run("root hash mismatch", func(t *testing.T) {
		a := freshAnchor(roots)
		a.put(resigned(kp, roots[0], func(r *notaryv1.SignedRoot) { r.RootHash = kp.placeholder() }))
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Contains(t, f[0].Detail, "root_hash mismatch")
	})
	t.Run("missing prev hash", func(t *testing.T) {
		a := freshAnchor(roots)
		nf := resigned(kp, first, func(r *notaryv1.SignedRoot) { r.PrevRootHash = nil })
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, nf)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Equal(t, KindChain, f[0].Kind)
	})
	t.Run("hash algorithm mix", func(t *testing.T) {
		a := freshAnchor(roots)
		a.put(resigned(kp, roots[0], func(r *notaryv1.SignedRoot) { r.HashAlg = notaryv1.HashAlgorithm_SHA_256 }))
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Contains(t, f[0].Detail, "hash_alg")
	})
	t.Run("timestamp order", func(t *testing.T) {
		a := freshAnchor(roots)
		nf := resigned(kp, first, func(r *notaryv1.SignedRoot) { r.NotaryTsFrom, r.NotaryTsTo = 500, 500 })
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, nf)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Contains(t, f[0].Detail, "strictly increasing")
	})
	t.Run("predecessor without timestamp", func(t *testing.T) {
		a := freshAnchor(roots)
		a.put(resigned(kp, roots[0], func(r *notaryv1.SignedRoot) { r.NotaryTsFrom, r.NotaryTsTo = 0, 0 }))
		f, _, err := checkLeadingEdge(ctx, cfg(a), 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Contains(t, f[0].Detail, "no notary_ts_to")
	})
	t.Run("predecessor inside the window", func(t *testing.T) {
		c := cfg(base)
		c.FromTS = 500
		f, _, err := checkLeadingEdge(ctx, c, 0, first)
		require.NoError(t, err)
		require.Len(t, f, 1)
		assert.Contains(t, f[0].Detail, "inside the window")
	})
	t.Run("WORM lapsed predecessor is a note", func(t *testing.T) {
		a := freshAnchor(roots)
		a.put(resigned(kp, roots[0], func(r *notaryv1.SignedRoot) {
			r.Retention = retentionOf(map[string]interface{}{"mode": "relative", "P": "P1D"})
		}))
		a.proofs["e1"] = wormExpiredProof
		c := cfg(a)
		c.TrustedNowMs = 10_000_000_000
		f, note, err := checkLeadingEdge(ctx, c, 0, first)
		require.NoError(t, err)
		assert.Empty(t, f)
		assert.Contains(t, note, "WORM expired")
	})
}

func walkCfg(kp testKeyPair, a AnchorClient, toTS int64) Config {
	return Config{FromTS: 0, ToTS: toTS, Anchor: a, NotaryPubKey: kp.ring}
}

func noNote(string) {}

func TestCheckTrailingEdgeLookupErrors(t *testing.T) {
	ctx := context.Background()
	kp, roots, a := edgeChain(t, 3)

	a.firstErr = &IndexedRootMissingError{Partition: 0, RootID: "ghost"}
	f, err := checkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, &roots[1], nil, noNote)
	require.NoError(t, err)
	require.Len(t, f, 1)
	assert.Contains(t, f[0].Detail, "ghost")

	a.firstErr = ErrMalformedRootKey
	f, err = checkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, &roots[1], nil, noNote)
	require.NoError(t, err)
	require.Len(t, f, 1)
	assert.Equal(t, KindListingMismatch, f[0].Kind)

	a.firstErr = errors.New("index down")
	_, err = checkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, &roots[1], nil, noNote)
	require.ErrorContains(t, err, "index down")

	// A walk failure surfaces as an error from the outer check.
	a.firstErr = nil
	a.first = &roots[2]
	a.verifyErr = errors.New("proof down")
	_, err = checkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, &roots[1], &AnchorPointer{RootID: "e3", NotaryTsTo: 3000}, noNote)
	require.ErrorContains(t, err, "proof down")
}

func TestWalkTrailingEdgeHeadFallback(t *testing.T) {
	ctx := context.Background()
	kp, roots, a := edgeChain(t, 3)
	head := &AnchorPointer{RootID: "e3", NotaryTsTo: 3000}

	// The head is older than the window end: nothing to walk.
	f, err := walkTrailingEdge(ctx, walkCfg(kp, a, 5000), 0, nil, head, nil, noNote)
	require.NoError(t, err)
	assert.Empty(t, f)

	a.fetchErr["e3"] = ErrAmbiguousRoot
	f, err = walkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, nil, head, nil, noNote)
	require.NoError(t, err)
	require.Len(t, f, 1)
	assert.Contains(t, f[0].Detail, "ambiguous")

	a.fetchErr["e3"] = ErrMalformedRootKey
	f, err = walkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, nil, head, nil, noNote)
	require.NoError(t, err)
	require.Len(t, f, 1)
	assert.Equal(t, KindListingMismatch, f[0].Kind)

	a.fetchErr["e3"] = errors.New("fetch down")
	_, err = walkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, nil, head, nil, noNote)
	require.ErrorContains(t, err, "fetch down")

	// A head naming a root that does not exist is the head check's to report.
	delete(a.fetchErr, "e3")
	delete(a.roots, "e3")
	f, err = walkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, nil, head, nil, noNote)
	require.NoError(t, err)
	assert.Empty(t, f)

	// A head whose root is signed before the window end contradicts the
	// pointer; that too is the head check's to report.
	a.put(roots[0])
	f, err = walkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, nil, &AnchorPointer{RootID: "e1", NotaryTsTo: 3000}, nil, noNote)
	require.NoError(t, err)
	assert.Empty(t, f)
}

func TestWalkTrailingEdgeStartBeforeWindowEnd(t *testing.T) {
	ctx := context.Background()
	kp, roots, a := edgeChain(t, 3)
	start := roots[0] // ts 1000 < ToTS 2500
	f, err := walkTrailingEdge(ctx, walkCfg(kp, a, 2500), 0, nil, &AnchorPointer{RootID: "e3"}, &start, noNote)
	require.NoError(t, err)
	require.Len(t, f, 1)
	assert.Contains(t, f[0].Detail, "ended without a root")
}

func TestWalkTrailingEdgeHopLimit(t *testing.T) {
	ctx := context.Background()
	kp, roots, a := edgeChain(t, 5)
	a.trailingWalkSteps = 1
	start := roots[4]
	// ToTS 1500: e5, e4, e3 are all at or after it, so the walk needs more hops
	// than the limit allows.
	f, err := walkTrailingEdge(ctx, walkCfg(kp, a, 1500), 0, nil, &AnchorPointer{RootID: "e5"}, &start, noNote)
	require.NoError(t, err)
	require.Len(t, f, 1)
	assert.Equal(t, KindListingMismatch, f[0].Kind)
	assert.Contains(t, f[0].Detail, "exceeded")
}

func TestWalkTrailingEdgeChainBreaks(t *testing.T) {
	ctx := context.Background()
	kp, roots, _ := edgeChain(t, 5)
	head := &AnchorPointer{RootID: "e5"}
	start := roots[4]

	run := func(t *testing.T, toTS int64, mutate func(a *edgeAnchor), last *EnumeratedRoot) []Finding {
		t.Helper()
		a := freshAnchor(roots)
		if mutate != nil {
			mutate(a)
		}
		f, err := walkTrailingEdge(ctx, walkCfg(kp, a, toTS), 0, last, head, &start, noNote)
		require.NoError(t, err)
		return f
	}
	one := func(t *testing.T, f []Finding) Finding {
		t.Helper()
		require.Len(t, f, 1)
		return f[0]
	}

	t.Run("child hash mismatch", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) {
			a.put(resigned(kp, roots[3], func(r *notaryv1.SignedRoot) { r.RootHash = kp.placeholder() }))
		}, nil)
		assert.Contains(t, one(t, f).Detail, "root_hash mismatch")
	})
	t.Run("child hash algorithm mix", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) {
			a.put(resigned(kp, roots[3], func(r *notaryv1.SignedRoot) { r.HashAlg = notaryv1.HashAlgorithm_SHA_256 }))
		}, nil)
		assert.Contains(t, one(t, f).Detail, "hash_alg")
	})
	t.Run("child timestamp order", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) {
			a.put(resigned(kp, roots[3], func(r *notaryv1.SignedRoot) { r.NotaryTsFrom, r.NotaryTsTo = 5000, 5000 }))
		}, nil)
		assert.Contains(t, one(t, f).Detail, "strictly increasing")
	})
	t.Run("walked root unsigned", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) {
			a.put(editedUnsigned(roots[3], func(r *notaryv1.SignedRoot) { r.TreeSize = 99 }))
		}, nil)
		assert.Equal(t, KindRootSignature, one(t, f).Kind)
	})
	t.Run("walked root proof not ok", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) { a.proofs["e4"] = AnchorProofResult{Detail: "no"} }, nil)
		assert.Equal(t, KindAnchorProof, one(t, f).Kind)
	})
	t.Run("walked root without timestamp", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) {
			a.put(resigned(kp, roots[3], func(r *notaryv1.SignedRoot) { r.NotaryTsFrom, r.NotaryTsTo = 0, 0 }))
		}, nil)
		assert.Contains(t, one(t, f).Detail, "no notary_ts_to")
	})
	t.Run("predecessor ambiguous", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) { a.fetchErr["e4"] = ErrAmbiguousRoot }, nil)
		assert.Contains(t, one(t, f).Detail, "ambiguous")
	})
	t.Run("predecessor malformed key", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) { a.fetchErr["e4"] = ErrMalformedRootKey }, nil)
		assert.Equal(t, KindListingMismatch, one(t, f).Kind)
	})
	t.Run("predecessor fetch error", func(t *testing.T) {
		a := freshAnchor(roots)
		a.fetchErr["e4"] = errors.New("fetch down")
		_, err := walkTrailingEdge(ctx, walkCfg(kp, a, 3500), 0, nil, head, &start, noNote)
		require.ErrorContains(t, err, "fetch down")
	})
	t.Run("predecessor missing", func(t *testing.T) {
		f := run(t, 3500, func(a *edgeAnchor) { delete(a.roots, "e4") }, nil)
		assert.Contains(t, one(t, f).Detail, "does not exist")
	})
	t.Run("genesis reached inside the walk", func(t *testing.T) {
		// Every root is at or after ToTS and e1 is genesis: the walk stops
		// there and the chain contradicts the (empty) enumeration.
		f := run(t, 500, nil, nil)
		assert.Empty(t, f)
	})

	// The walk meets the last enumerated root: ToTS 3500, last is e3, the first
	// root after the window is e4.
	s4 := roots[3]
	lastRun := func(t *testing.T, last EnumeratedRoot) []Finding {
		t.Helper()
		a := freshAnchor(roots)
		f, err := walkTrailingEdge(ctx, walkCfg(kp, a, 3500), 0, &last, head, &s4, noNote)
		require.NoError(t, err)
		return f
	}
	t.Run("healthy meeting the last root", func(t *testing.T) {
		assert.Empty(t, lastRun(t, roots[2]))
	})
	t.Run("last root hash mismatch", func(t *testing.T) {
		f := lastRun(t, resigned(kp, roots[2], func(r *notaryv1.SignedRoot) { r.RootHash = kp.placeholder() }))
		assert.Contains(t, one(t, f).Detail, "root_hash mismatch")
	})
	t.Run("last root hash algorithm mix", func(t *testing.T) {
		f := lastRun(t, resigned(kp, roots[2], func(r *notaryv1.SignedRoot) { r.HashAlg = notaryv1.HashAlgorithm_SHA_256 }))
		assert.Contains(t, one(t, f).Detail, "hash_alg")
	})
	t.Run("last root timestamp order", func(t *testing.T) {
		f := lastRun(t, resigned(kp, roots[2], func(r *notaryv1.SignedRoot) { r.NotaryTsFrom, r.NotaryTsTo = 4500, 4500 }))
		assert.Contains(t, one(t, f).Detail, "strictly increasing")
	})
	t.Run("zero roots enumerated but window root withheld", func(t *testing.T) {
		a := freshAnchor(roots)
		c := walkCfg(kp, a, 3500)
		c.FromTS = 2500
		f, err := walkTrailingEdge(ctx, c, 0, nil, head, &s4, noNote)
		require.NoError(t, err)
		assert.Equal(t, KindPartitionCoverage, one(t, f).Kind)
	})
}
