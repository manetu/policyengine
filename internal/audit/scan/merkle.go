//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"fmt"
	"sort"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// sortedLeafHashes decodes leaves (as returned by GET /api/v1/notary/leaves),
// orders them by LeafIndex and returns each leaf's raw content hash. leaf_index
// IS the tree's array order and the /leaves endpoint does not itself guarantee
// response order. The indexes must be a dense 0..n-1 sequence, and every hash
// must be exactly the digest length of alg: the length is never assumed.
func sortedLeafHashes(alg notaryv1.HashAlgorithm, leaves []LeafRow) ([]LeafRow, [][]byte, error) {
	n, err := auditcore.DigestLen(alg)
	if err != nil {
		return nil, nil, err
	}
	sorted := make([]LeafRow, len(leaves))
	copy(sorted, leaves)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].LeafIndex < sorted[j].LeafIndex })
	hashes := make([][]byte, len(sorted))
	for i, l := range sorted {
		if l.LeafIndex != int64(i) {
			return nil, nil, fmt.Errorf("leaf_index values are not a dense 0..n-1 sequence (got %d at position %d)", l.LeafIndex, i)
		}
		h, err := auditcore.B64URLDecode(l.LeafHashB64)
		if err != nil {
			return nil, nil, fmt.Errorf("leaf %d: leaf hash is not base64url: %v", l.LeafIndex, err)
		}
		if len(h) != n {
			return nil, nil, fmt.Errorf("leaf %d: leaf hash is %d bytes, want %d for %s", l.LeafIndex, len(h), n, alg)
		}
		hashes[i] = h
	}
	return sorted, hashes, nil
}

// buildLeafTree builds the batch Merkle tree over the positioned leaf hashes of
// leaves under the root's signed hash_alg, partition and notary_ts_to (the
// notary seals every root at one instant, so the positioned leaf's notary_ts is
// the root's notary_ts_to; see spec "Positioned leaf"). It returns the leaves in
// leaf_index order alongside the tree.
func buildLeafTree(root *notaryv1.SignedRoot, leaves []LeafRow) ([]LeafRow, [][][]byte, error) {
	if len(leaves) == 0 {
		return nil, nil, fmt.Errorf("no leaves to build a tree from")
	}
	alg := root.GetHashAlg()
	sorted, hashes, err := sortedLeafHashes(alg, leaves)
	if err != nil {
		return nil, nil, err
	}
	positioned := make([][]byte, len(sorted))
	for i, l := range sorted {
		lh, err := verify.PositionedLeafHash(alg, root.GetPartition(), l.Seq, uint64(l.LeafIndex), root.GetNotaryTsTo(), hashes[i], l.ID) // #nosec G115 -- LeafIndex == i >= 0
		if err != nil {
			return nil, nil, err
		}
		positioned[i] = lh
	}
	return sorted, auditcore.BuildTree(alg, positioned), nil
}

// recomputeBatchRoot rebuilds the batch Merkle tree from leaves (as returned
// by GET /api/v1/notary/leaves) and returns its root hash bytes -- scan step 7.
// The hash algorithm, partition and notary_ts_to all come from the root's own
// signed payload; the scan does not check the notary_ts_from == notary_ts_to
// invariant itself: a root that broke it would also fail the signed-root Merkle
// comparison in step 7.
//
// Spec: audit-integrity-spec, "Completeness scan", step 7 (batch density).
func recomputeBatchRoot(root *notaryv1.SignedRoot, leaves []LeafRow) ([]byte, error) {
	_, tree, err := buildLeafTree(root, leaves)
	if err != nil {
		return nil, fmt.Errorf("scan: recompute-batch-root: %w", err)
	}
	return auditcore.Root(tree)
}
