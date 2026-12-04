//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// streamAnchor serves a caller-supplied RootIterator for every window, so a
// test controls exactly what the enumeration yields (and how lazily).
type streamAnchor struct {
	*fakeAnchorClient
	open func() RootIterator
}

func (s streamAnchor) EnumerateRootsInWindow(context.Context, int, int64, int64) (RootIterator, error) {
	return s.open(), nil
}

// genRoots lazily generates n chained heartbeat roots (notary_ts_to 1..n)
// without retaining any; onRoot is called with each index as it is produced.
type genRoots struct {
	n, i   int
	onRoot func(i int)
}

func (g *genRoots) Next(context.Context) (EnumeratedRoot, bool, error) {
	if g.i >= g.n {
		return EnumeratedRoot{}, false, nil
	}
	i := g.i
	g.i++
	if g.onRoot != nil {
		g.onRoot(i)
	}
	p := &notaryv1.SignedRoot{
		RootHash:       []byte(fmt.Sprintf("h%d", i)),
		PartitionCount: 1,
		NotaryTsTo:     int64(i + 1),
	}
	if i > 0 {
		p.PrevRootId = fmt.Sprintf("r%d", i-1)
		p.PrevRootHash = []byte(fmt.Sprintf("h%d", i-1))
	}
	return EnumeratedRoot{RootID: fmt.Sprintf("r%d", i), Root: p}, true, nil
}

func (g *genRoots) Close() error { return nil }

// TestScanStreamsRootsWithFlatHeap scans a window of 2M+ roots and asserts the
// heap does not grow with the number of roots: the scan holds O(1) roots per
// partition, never the window's list.
func TestScanStreamsRootsWithFlatHeap(t *testing.T) {
	if testing.Short() {
		t.Skip("2M-root scan skipped in -short mode")
	}
	const total = 2_100_000
	const sampleEvery = 300_000

	var samples []uint64
	sample := func(i int) {
		if i%sampleEvery != 0 {
			return
		}
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		samples = append(samples, m.HeapAlloc)
	}

	kp := genTestKeyPair(t)
	ns := newFakeNotaryServer(t)
	fa := newFakeAnchorClient()
	fa.setSignedHead(t, kp, 0, &AnchorPointer{RootID: "head", ToSeq: 0, NotaryTsTo: 1})
	anchor := streamAnchor{fakeAnchorClient: fa, open: func() RootIterator {
		return &genRoots{n: total, onRoot: sample}
	}}

	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: total + 10,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		MaxFindingsInMemory: -1, // the generated roots are unsigned: count the findings, keep none
	})
	require.NoError(t, err)
	assert.Equal(t, total, result.RootsWalked)
	// The roots are deliberately unsigned; nothing else may be wrong with the
	// stream (chain, offsets, ordering).
	assert.Equal(t, map[string]int{"root-signature": total}, result.FindingsByKind)

	t.Logf("heap samples (bytes): %v", samples)
	require.GreaterOrEqual(t, len(samples), 6)
	base := samples[1] // after warm-up
	for _, s := range samples[2:] {
		assert.Less(t, int64(s)-int64(base), int64(48<<20),
			"heap grew with the window: %v", samples)
	}
}

func orderedHeartbeats(t *testing.T, kp testKeyPair, tss ...int64) []EnumeratedRoot {
	t.Helper()
	var out []EnumeratedRoot
	var prevID string
	var prevHash []byte
	for i, ts := range tss {
		hash := kp.digest([]byte(fmt.Sprintf("hash-%d", i)))
		id := fmt.Sprintf("root-%d", i)
		out = append(out, rootAs(id, buildSignedRoot(t, kp, hash, 0, 1, 0, 0, 0, ts, prevID, prevHash)))
		prevID, prevHash = id, hash
	}
	return out
}

func scanStream(t *testing.T, kp testKeyPair, roots []EnumeratedRoot) Result {
	t.Helper()
	ns := newFakeNotaryServer(t)
	fa := newFakeAnchorClient()
	fa.setSignedHead(t, kp, 0, &AnchorPointer{RootID: "head", ToSeq: 0, NotaryTsTo: 1})
	anchor := streamAnchor{fakeAnchorClient: fa, open: func() RootIterator { return SliceRoots(roots) }}
	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 1000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	return result
}

func TestScanOutOfOrderEnumerationIsAFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	// A valid chain whose listing order (ts 100, 300, 200) is not ascending.
	result := scanStream(t, kp, orderedHeartbeats(t, kp, 100, 300, 200))
	require.Equal(t, 2, result.ExitCode)
	// The listing-order finding, and the chain rule it also breaks: root-2's
	// notary_ts_to (200) does not exceed its predecessor's (300).
	require.Len(t, result.Findings, 2, "%+v", result.Findings)
	for _, f := range result.Findings {
		assert.Equal(t, KindChain, f.Kind)
		assert.Equal(t, "root-2", f.RootID)
	}
	assert.Contains(t, result.Findings[0].Detail, "out of order")
	assert.Contains(t, result.Findings[1].Detail, "not strictly increasing")
}

func TestScanInOrderStreamIsClean(t *testing.T) {
	kp := genTestKeyPair(t)
	result := scanStream(t, kp, orderedHeartbeats(t, kp, 100, 200, 300, 400))
	assert.Empty(t, result.Findings)
	assert.Equal(t, 0, result.ExitCode)
	assert.Equal(t, 4, result.RootsWalked)
}

// root-1 and root-2 share ts 200 and are listed out of chain order: the scan
// puts them in chain order (no "out of order" finding) and reports the tie
// itself, once, as a violation of the strictly-increasing chain rule.
func TestScanEqualTimestampsAreAChainFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	roots := orderedHeartbeats(t, kp, 100, 200, 200, 300)
	roots[1], roots[2] = roots[2], roots[1]
	result := scanStream(t, kp, roots)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "%+v", result.Findings)
	f := result.Findings[0]
	assert.Equal(t, KindChain, f.Kind)
	assert.Equal(t, "root-2", f.RootID)
	assert.Contains(t, f.Detail, "not strictly increasing")
	assert.NotContains(t, f.Detail, "out of order")
	assert.Equal(t, 4, result.RootsWalked)
}

// errAfter yields roots, then fails with err.
type errAfter struct {
	roots []EnumeratedRoot
	err   error
	pos   int
}

func (e *errAfter) Next(context.Context) (EnumeratedRoot, bool, error) {
	if e.pos >= len(e.roots) {
		return EnumeratedRoot{}, false, e.err
	}
	e.pos++
	return e.roots[e.pos-1], true, nil
}
func (e *errAfter) Close() error { return nil }

func TestScanMidStreamAbsentPredecessorIsAChainFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	roots := orderedHeartbeats(t, kp, 100, 200)
	ns := newFakeNotaryServer(t)
	anchor := streamAnchor{fakeAnchorClient: newFakeAnchorClient(), open: func() RootIterator {
		return &errAfter{roots: roots, err: &AbsentPredecessorError{Partition: 0, PredecessorID: "gone", NamedBy: "root-1"}}
	}}
	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 1000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	require.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, KindChain, result.Findings[0].Kind)
	assert.Equal(t, "root-1", result.Findings[0].RootID)
	assert.Equal(t, 2, result.RootsWalked, "roots streamed before the failure keep their verdicts")
}
