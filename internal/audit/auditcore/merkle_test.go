//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// testAlg is the default hash algorithm; TestMerkleBothAlgorithms covers
// SHA-256 as well.
const testAlg = notaryv1.HashAlgorithm_SHA_384

func leafHashes(n int) [][]byte {
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		out[i] = testLeafHash([]byte{byte(i)})
	}
	return out
}

func TestBuildTreeSingleLeaf(t *testing.T) {
	t.Parallel()

	leaves := leafHashes(1)
	tree := BuildTree(testAlg, leaves)
	root, err := Root(tree)
	require.NoError(t, err)
	proof, err := InclusionProof(tree, 0)
	require.NoError(t, err)
	assert.Empty(t, proof, "a single-leaf tree's root IS the leaf node hash; no audit path")
	assert.True(t, VerifyInclusion(testAlg, root, leaves[0], proof))
}

func TestBuildTreeInclusionAllSizes(t *testing.T) {
	t.Parallel()

	// Cover both even and odd leaf counts to exercise RFC 6962 odd-count
	// promotion at every level.
	for _, n := range []int{1, 2, 3, 4, 5, 7, 8, 13, 16} {
		n := n
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			t.Parallel()

			leaves := leafHashes(n)
			tree := BuildTree(testAlg, leaves)
			root, err := Root(tree)
			require.NoError(t, err)
			for i := 0; i < n; i++ {
				proof, err := InclusionProof(tree, i)
				require.NoError(t, err)
				assert.Truef(t, VerifyInclusion(testAlg, root, leaves[i], proof), "leaf %d/%d failed to verify", i, n)
			}
		})
	}
}

func TestVerifyInclusionRejectsTampering(t *testing.T) {
	t.Parallel()

	leaves := leafHashes(5)
	tree := BuildTree(testAlg, leaves)
	root, err := Root(tree)
	require.NoError(t, err)
	proof, err := InclusionProof(tree, 2)
	require.NoError(t, err)
	require.True(t, VerifyInclusion(testAlg, root, leaves[2], proof))

	// Wrong leaf.
	assert.False(t, VerifyInclusion(testAlg, root, leaves[3], proof))

	// Tampered proof step.
	tampered := make([]ProofStep, len(proof))
	copy(tampered, proof)
	tampered[0] = ProofStep{Hash: testLeafHash([]byte("evil")), Side: tampered[0].Side}
	assert.False(t, VerifyInclusion(testAlg, root, leaves[2], tampered))

	// Wrong root.
	assert.False(t, VerifyInclusion(testAlg, testLeafHash([]byte("not-the-root")), leaves[2], proof))
}

// TestVerifyInclusionRejectsEmptyProofOnMultiLeafTree is the multi-leaf
// counterpart to TestBuildTreeSingleLeaf's "empty proof valid" case: an empty
// proof is only a legitimate inclusion proof when the leaf IS the root
// (single-leaf tree). For any larger tree, an empty proof must fail --
// otherwise a stripped audit path could be mistaken for a valid one-leaf
// tree's proof.
func TestVerifyInclusionRejectsEmptyProofOnMultiLeafTree(t *testing.T) {
	t.Parallel()

	leaves := leafHashes(5)
	tree := BuildTree(testAlg, leaves)
	root, err := Root(tree)
	require.NoError(t, err)
	assert.False(t, VerifyInclusion(testAlg, root, leaves[2], nil), "empty proof must not verify against a multi-leaf root")
}

// TestVerifyInclusionRejectsWrongLengthProof proves a genuine proof's length
// is itself load-bearing: neither truncating it (dropping a real level) nor
// extending it (appending a bogus level) may still verify.
func TestVerifyInclusionRejectsWrongLengthProof(t *testing.T) {
	t.Parallel()

	leaves := leafHashes(8)
	tree := BuildTree(testAlg, leaves)
	root, err := Root(tree)
	require.NoError(t, err)
	proof, err := InclusionProof(tree, 3)
	require.NoError(t, err)
	require.True(t, VerifyInclusion(testAlg, root, leaves[3], proof))
	require.Len(t, proof, 3, "8-leaf tree has 3 levels above the leaves")

	truncated := proof[:len(proof)-1]
	assert.False(t, VerifyInclusion(testAlg, root, leaves[3], truncated), "a truncated (too-short) proof must not verify")

	extended := append(append([]ProofStep{}, proof...), ProofStep{Hash: testLeafHash([]byte("extra")), Side: SideRight})
	assert.False(t, VerifyInclusion(testAlg, root, leaves[3], extended), "an extended (too-long) proof must not verify")
}

func TestBuildTreePanicsOnEmpty(t *testing.T) {
	t.Parallel()

	assert.Panics(t, func() { BuildTree(testAlg, nil) })
}

func TestRootRejectsEmptyTree(t *testing.T) {
	t.Parallel()

	_, err := Root(nil)
	assert.Error(t, err)
}

func TestInclusionProofRejectsOutOfRangeLeafIndex(t *testing.T) {
	t.Parallel()

	tree := BuildTree(testAlg, leafHashes(3))

	_, err := InclusionProof(tree, -1)
	assert.Error(t, err)

	_, err = InclusionProof(tree, len(tree[0]))
	assert.Error(t, err)
}

// TestMerkleTreeShapeKnownVector locks in the exact odd-count promotion
// behavior against a hand-worked 3-leaf tree, so a future refactor can't
// silently change tree shape while inclusion proofs still happen to verify.
func TestMerkleTreeShapeKnownVector(t *testing.T) {
	t.Parallel()

	leaves := leafHashes(3)
	tree := BuildTree(testAlg, leaves)
	require.Len(t, tree, 3, "3 leaves -> level0(3) -> level1(2, promoted+paired) -> level2(1, root)")
	require.Len(t, tree[0], 3)
	require.Len(t, tree[1], 2)
	require.Len(t, tree[2], 1)

	// level1[0] = node_hash(leaf0, leaf1); level1[1] = leaf2 promoted unchanged.
	expectedPair := NodeHash(testAlg, LeafNodeHash(testAlg, leaves[0]), LeafNodeHash(testAlg, leaves[1]))
	expectedPromoted := LeafNodeHash(testAlg, leaves[2])
	assert.Equal(t, expectedPair, tree[1][0])
	assert.Equal(t, expectedPromoted, tree[1][1])

	// Leaf 2's proof carries no step for its own promotion, only the final pairing.
	proof, err := InclusionProof(tree, 2)
	require.NoError(t, err)
	require.Len(t, proof, 1)
	assert.Equal(t, tree[1][0], proof[0].Hash)
	assert.Equal(t, SideLeft, proof[0].Side)
}

// TestMerkleTreeShapeKnownVectorSideRight is the SideRight counterpart to
// TestMerkleTreeShapeKnownVector's hand-pinned SideLeft case. Without this,
// nothing in the suite hand-verifies a SideRight step: every other test
// derives its expected side from InclusionProof's own output, so a
// systematic left/right swap in InclusionProof (or in VerifyInclusion's
// consumption of Side) would go undetected.
func TestMerkleTreeShapeKnownVectorSideRight(t *testing.T) {
	t.Parallel()

	leaves := leafHashes(3)
	tree := BuildTree(testAlg, leaves)
	require.Len(t, tree, 3)

	// Leaf 0 is paired (not promoted) at both levels, so both its proof
	// steps have their sibling on the right: level0 sibling is leaf1's
	// node hash; level1 sibling is leaf2's promoted node hash.
	proof, err := InclusionProof(tree, 0)
	require.NoError(t, err)
	require.Len(t, proof, 2)
	assert.Equal(t, LeafNodeHash(testAlg, leaves[1]), proof[0].Hash)
	assert.Equal(t, SideRight, proof[0].Side)
	assert.Equal(t, LeafNodeHash(testAlg, leaves[2]), proof[1].Hash)
	assert.Equal(t, SideRight, proof[1].Side)
}

// TestVerifyInclusionRejectsSideSwap proves left/right ordering is
// cryptographically load-bearing: flipping a valid proof step's Side while
// leaving its Hash unchanged must be rejected. Without this test, a
// hypothetical Left/Right-swapped VerifyInclusion implementation would pass
// every other test in the suite, since none of them independently pin which
// side a sibling belongs on.
func TestVerifyInclusionRejectsSideSwap(t *testing.T) {
	t.Parallel()

	leaves := leafHashes(5)
	tree := BuildTree(testAlg, leaves)
	root, err := Root(tree)
	require.NoError(t, err)
	proof, err := InclusionProof(tree, 2)
	require.NoError(t, err)
	require.NotEmpty(t, proof)
	require.True(t, VerifyInclusion(testAlg, root, leaves[2], proof))

	swapped := make([]ProofStep, len(proof))
	copy(swapped, proof)
	if swapped[0].Side == SideLeft {
		swapped[0].Side = SideRight
	} else {
		swapped[0].Side = SideLeft
	}
	assert.False(t, VerifyInclusion(testAlg, root, leaves[2], swapped))
}

// TestRFC6962KnownVectors checks hard-coded digests from the published
// Certificate Transparency reference test vectors, so a swapped or omitted
// domain-separator byte cannot move both sides of the comparison together.
func TestRFC6962KnownVectors(t *testing.T) {
	t.Parallel()

	inputs := [][]byte{
		{},
		{0x00},
		{0x10},
		{0x20, 0x21},
	}
	// Leaf hash of the empty string: SHA-256(0x00).
	assert.Equal(t, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d", hex.EncodeToString(LeafNodeHash(notaryv1.HashAlgorithm_SHA_256, inputs[0])))

	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
	}
	for n := 1; n <= len(inputs); n++ {
		// BuildTree applies the 0x00 leaf prefix itself, so it takes raw
		// RFC 6962 leaf data.
		root, err := Root(BuildTree(notaryv1.HashAlgorithm_SHA_256, inputs[:n]))
		require.NoError(t, err)
		assert.Equalf(t, roots[n-1], hex.EncodeToString(root), "root of first %d RFC 6962 vector leaves", n)
	}
}

func testLeafHash(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func TestExpectedAuditPathLengthMaxInt64(t *testing.T) {
	// 63 halvings of 2^63-1 reach 1; the old (size+1)/2 overflowed.
	got := ExpectedAuditPathLength(0, math.MaxInt64)
	assert.Equal(t, int64(63), got)
}

// TestExpectedAuditPathSidesMatchesInclusionProof checks, for every leaf of
// every tree size up to 40 (including every odd-count promotion pattern), that
// the sides derived from the two sizes alone are exactly the sides, in order,
// of the proof the tree itself produces.
func TestExpectedAuditPathSidesMatchesInclusionProof(t *testing.T) {
	t.Parallel()

	for size := 1; size <= 40; size++ {
		leaves := make([][]byte, size)
		for i := range leaves {
			leaves[i] = []byte{byte(i), byte(size)}
		}
		tree := BuildTree(testAlg, leaves)
		for idx := 0; idx < size; idx++ {
			proof, err := InclusionProof(tree, idx)
			require.NoError(t, err)
			want := make([]Side, len(proof))
			for i, step := range proof {
				want[i] = step.Side
			}
			got := ExpectedAuditPathSides(int64(idx), int64(size))
			assert.Equal(t, want, append([]Side{}, got...), "size %d index %d", size, idx)
			assert.EqualValues(t, len(got), ExpectedAuditPathLength(int64(idx), int64(size)), "size %d index %d", size, idx)
		}
	}
}

// TestMerkleBothAlgorithms checks that trees built with SHA-384 and SHA-256 verify
// under their own algorithm only, at every size, and that their roots differ.
func TestMerkleBothAlgorithms(t *testing.T) {
	t.Parallel()
	for n := 1; n <= 9; n++ {
		leaves := leafHashes(n)
		roots := map[notaryv1.HashAlgorithm][]byte{}
		for _, alg := range []notaryv1.HashAlgorithm{notaryv1.HashAlgorithm_SHA_384, notaryv1.HashAlgorithm_SHA_256} {
			tree := BuildTree(alg, leaves)
			root, err := Root(tree)
			require.NoError(t, err)
			roots[alg] = root
			size, err := DigestLen(alg)
			require.NoError(t, err)
			assert.Len(t, root, size)
			for i := range leaves {
				proof, err := InclusionProof(tree, i)
				require.NoError(t, err)
				assert.Truef(t, VerifyInclusion(alg, root, leaves[i], proof), "%s leaf %d/%d", alg, i, n)
			}
		}
		assert.NotEqual(t, roots[notaryv1.HashAlgorithm_SHA_384], roots[notaryv1.HashAlgorithm_SHA_256])
	}
}

func TestDigestRejectsUnspecifiedAndUnknown(t *testing.T) {
	t.Parallel()
	for _, alg := range []notaryv1.HashAlgorithm{notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, 99} {
		_, err := Digest(alg, []byte("x"))
		assert.Error(t, err)
		_, err = DigestLen(alg)
		assert.Error(t, err)
		assert.False(t, SupportedHashAlg(alg))
	}
	d, err := Digest(notaryv1.HashAlgorithm_SHA_384, nil)
	require.NoError(t, err)
	assert.Equal(t, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b", hex.EncodeToString(d))
}
