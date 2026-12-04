//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package auditcore holds the primitives shared by pkg/audit/verify (the
// offline bundle verifier) and internal/audit/scan (the online completeness
// scan): hash-algorithm dispatch and digests, byte and base64url encoders, the
// S3 root key layout, RFC 6962 Merkle tree helpers, ISO 8601 retention-floor
// evaluation, and immudb HTree leaf hashing. It is internal so these helpers
// are not part of the public pkg/audit/verify API.
package auditcore

import (
	"bytes"
	"fmt"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Side identifies which side of a Merkle audit-path step a sibling hash
// occupies relative to the node being folded upward.
type Side int

// Sibling positions for a Merkle audit-path step.
const (
	SideLeft Side = iota
	SideRight
)

// ProofStep is one sibling hash in a Merkle inclusion audit path.
type ProofStep struct {
	Hash []byte
	Side Side
}

// LeafNodeHash applies the RFC 6962 §2.1 leaf domain separator, preventing
// second-preimage attacks between leaves and internal nodes.
func LeafNodeHash(alg notaryv1.HashAlgorithm, data []byte) []byte {
	return mustDigest(alg, ConcatBytes([]byte{0x00}, data))
}

// NodeHash applies the RFC 6962 §2.1 internal-node domain separator.
func NodeHash(alg notaryv1.HashAlgorithm, left, right []byte) []byte {
	return mustDigest(alg, ConcatBytes([]byte{0x01}, left, right))
}

// nextLevel pairs adjacent nodes and promotes the last node unchanged when
// the level has an odd count (RFC 6962 odd-count rule; no duplicate-last-leaf
// padding).
func nextLevel(alg notaryv1.HashAlgorithm, level [][]byte) [][]byte {
	n := len(level)
	result := make([][]byte, 0, (n+1)/2)
	for i := 0; i < n; {
		if i == n-1 {
			result = append(result, level[i])
			i++
		} else {
			result = append(result, NodeHash(alg, level[i], level[i+1]))
			i += 2
		}
	}
	return result
}

// BuildTree builds an RFC 6962-compliant binary Merkle tree from a sequence
// of leaf-data byte slices. Level 0 holds digest(0x00||leafData) for each
// leaf (leaf domain separation); higher levels use digest(0x01||left||right)
// (internal domain separation), the digest being the chain's hash_alg
// (SHA-384 by default). Odd counts promote the last node unchanged.
// Returns the tree as a slice of levels: levels[0] is the leaf-node hashes,
// levels[len(levels)-1] is [root]. Panics if leafHashes is empty -- the
// caller guarantees non-empty batches: a root with no leaves is a heartbeat,
// which has no tree and whose root_hash is only length-checked (spec "Heartbeat roots").
func BuildTree(alg notaryv1.HashAlgorithm, leafHashes [][]byte) [][][]byte {
	if len(leafHashes) == 0 {
		panic("auditcore: BuildTree: leafHashes must not be empty")
	}
	level0 := make([][]byte, len(leafHashes))
	for i, lh := range leafHashes {
		level0[i] = LeafNodeHash(alg, lh)
	}
	levels := [][][]byte{level0}
	for len(levels[len(levels)-1]) > 1 {
		levels = append(levels, nextLevel(alg, levels[len(levels)-1]))
	}
	return levels
}

// Root returns the root hash (one digest long) from a tree built by BuildTree. Returns
// an error if tree is empty or nil.
func Root(tree [][][]byte) ([]byte, error) {
	if len(tree) == 0 {
		return nil, fmt.Errorf("auditcore: Root: tree must not be empty")
	}
	last := tree[len(tree)-1]
	if len(last) == 0 {
		return nil, fmt.Errorf("auditcore: Root: tree root level must not be empty")
	}
	return last[0], nil
}

// InclusionProof returns the audit path for the leaf at leafIndex. A
// promoted node (the last node in an odd-count level) has no sibling and
// produces no proof step. Returns an error if leafIndex is out of range for
// the tree's leaf level.
func InclusionProof(tree [][][]byte, leafIndex int) ([]ProofStep, error) {
	if len(tree) == 0 {
		return nil, fmt.Errorf("auditcore: InclusionProof: tree must not be empty")
	}
	if leafIndex < 0 || leafIndex >= len(tree[0]) {
		return nil, fmt.Errorf("auditcore: InclusionProof: leafIndex %d out of range [0, %d)", leafIndex, len(tree[0]))
	}
	var proof []ProofStep
	idx := leafIndex
	for l := 0; l < len(tree)-1; l++ {
		level := tree[l]
		n := len(level)
		if n%2 == 1 && idx == n-1 {
			// Promoted: last node in an odd-count level carries up unchanged.
			idx /= 2
			continue
		}
		var sibIdx int
		var side Side
		if idx%2 == 0 {
			sibIdx, side = idx+1, SideRight
		} else {
			sibIdx, side = idx-1, SideLeft
		}
		proof = append(proof, ProofStep{Hash: level[sibIdx], Side: side})
		idx /= 2
	}
	return proof, nil
}

// VerifyInclusion reports whether leafHash is a member of the tree with the
// given root hash, per the audit path produced by InclusionProof.
func VerifyInclusion(alg notaryv1.HashAlgorithm, rootHash, leafHash []byte, proof []ProofStep) bool {
	cur := LeafNodeHash(alg, leafHash)
	for _, step := range proof {
		if step.Side == SideLeft {
			cur = NodeHash(alg, step.Hash, cur)
		} else {
			cur = NodeHash(alg, cur, step.Hash)
		}
	}
	return bytes.Equal(cur, rootHash)
}

// ExpectedAuditPathSides is the side of the sibling at each audit-path step for
// leafIndex within a tree of treeSize leaves: the sibling of a left child (even
// index) is on the right, and of a right child (odd index) on the left. A node
// that is promoted because its level has an odd count has no sibling and
// contributes no step. It is the sequence InclusionProof produces, derived from
// the two sizes alone, so a verifier can require a bundle's proof to have
// exactly this shape (spec "Inclusion proof").
func ExpectedAuditPathSides(leafIndex, treeSize int64) []Side {
	var sides []Side
	idx, size := leafIndex, treeSize
	for size > 1 {
		if size%2 != 1 || idx != size-1 {
			if idx%2 == 0 {
				sides = append(sides, SideRight)
			} else {
				sides = append(sides, SideLeft)
			}
		}
		idx /= 2
		size = size/2 + size%2
	}
	return sides
}

// ExpectedAuditPathLength is the number of audit-path steps RFC 6962 §2.1.1
// mandates for leafIndex within a tree of treeSize leaves, mirroring
// InclusionProof's promotion rule over plain sizes (no hashing). Verification
// itself checks the sides from ExpectedAuditPathSides; this independent
// computation is the cross-check the tests hold that against.
func ExpectedAuditPathLength(leafIndex, treeSize int64) int64 {
	var steps int64
	idx, size := leafIndex, treeSize
	for size > 1 {
		if size%2 != 1 || idx != size-1 {
			steps++
		}
		idx /= 2
		size = size/2 + size%2
	}
	return steps
}
