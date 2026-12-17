//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

var hashAlgs = []notaryv1.HashAlgorithm{notaryv1.HashAlgorithm_SHA_384, notaryv1.HashAlgorithm_SHA_256}

func signedRootFor(alg notaryv1.HashAlgorithm, partition uint32, notaryTs int64) *notaryv1.SignedRoot {
	return &notaryv1.SignedRoot{HashAlg: alg, Partition: partition, NotaryTsTo: notaryTs}
}

func leafRows(alg notaryv1.HashAlgorithm, n int) []LeafRow {
	leaves := make([]LeafRow, n)
	for i := 0; i < n; i++ {
		h, err := auditcore.Digest(alg, []byte{byte(i)})
		if err != nil {
			panic(err)
		}
		leaves[i] = LeafRow{ID: fmt.Sprintf("id-%d", i), Seq: int64(10 + i), LeafIndex: int64(i), LeafHashB64: auditcore.B64URLEncode(h)}
	}
	return leaves
}

func TestRecomputeBatchRootMatchesBuiltTree(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			const partition, notaryTs = 1, int64(999)
			leaves := leafRows(alg, 4)
			positioned := make([][]byte, len(leaves))
			for i, l := range leaves {
				raw, err := auditcore.B64URLDecode(l.LeafHashB64)
				require.NoError(t, err)
				positioned[i], err = verify.PositionedLeafHash(alg, partition, l.Seq, uint64(l.LeafIndex), notaryTs, raw, l.ID)
				require.NoError(t, err)
			}
			wantRoot, err := auditcore.Root(auditcore.BuildTree(alg, positioned))
			require.NoError(t, err)

			gotRoot, err := recomputeBatchRoot(signedRootFor(alg, partition, notaryTs), leaves)
			require.NoError(t, err)
			assert.Equal(t, wantRoot, gotRoot)
		})
	}
}

// The two algorithms must produce different roots over the same leaf bytes, and
// the digest length must follow the signed hash_alg, never a constant.
func TestRecomputeBatchRootFollowsTheSignedAlgorithm(t *testing.T) {
	r384, err := recomputeBatchRoot(signedRootFor(notaryv1.HashAlgorithm_SHA_384, 0, 1), leafRows(notaryv1.HashAlgorithm_SHA_384, 3))
	require.NoError(t, err)
	r256, err := recomputeBatchRoot(signedRootFor(notaryv1.HashAlgorithm_SHA_256, 0, 1), leafRows(notaryv1.HashAlgorithm_SHA_256, 3))
	require.NoError(t, err)
	assert.Len(t, r384, 48)
	assert.Len(t, r256, 32)
}

// A served leaf's id is part of the signed leaf (format_version 2), so relabelling
// a leaf in the /leaves response must change the recomputed root: this is what
// makes the id -> position mapping tamper-evident.
func TestRecomputeBatchRootBindsTheLeafID(t *testing.T) {
	alg := notaryv1.HashAlgorithm_SHA_384
	root := signedRootFor(alg, 0, 1)
	leaves := leafRows(alg, 3)
	want, err := recomputeBatchRoot(root, leaves)
	require.NoError(t, err)

	relabelled := append([]LeafRow(nil), leaves...)
	relabelled[1].ID = "some-other-id"
	got, err := recomputeBatchRoot(root, relabelled)
	require.NoError(t, err)
	assert.NotEqual(t, want, got, "changing a leaf id must change the recomputed root")
}

func TestRecomputeBatchRootRejectsWrongSizedLeafHash(t *testing.T) {
	// 32-byte hashes under a SHA-384 root, and 48-byte hashes under SHA-256.
	_, err := recomputeBatchRoot(signedRootFor(notaryv1.HashAlgorithm_SHA_384, 0, 1), leafRows(notaryv1.HashAlgorithm_SHA_256, 2))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "want 48")
	_, err = recomputeBatchRoot(signedRootFor(notaryv1.HashAlgorithm_SHA_256, 0, 1), leafRows(notaryv1.HashAlgorithm_SHA_384, 2))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "want 32")
}

func TestRecomputeBatchRootRejectsUnspecifiedAlgorithm(t *testing.T) {
	_, err := recomputeBatchRoot(signedRootFor(notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, 0, 1), leafRows(notaryv1.HashAlgorithm_SHA_384, 2))
	assert.Error(t, err)
}

func TestRecomputeBatchRootOrderIndependentOfResponseOrder(t *testing.T) {
	alg := notaryv1.HashAlgorithm_SHA_384
	l := leafRows(alg, 2)
	root := signedRootFor(alg, 0, 1)

	inOrder, err := recomputeBatchRoot(root, []LeafRow{l[0], l[1]})
	require.NoError(t, err)
	reversed, err := recomputeBatchRoot(root, []LeafRow{l[1], l[0]})
	require.NoError(t, err)
	assert.Equal(t, inOrder, reversed, "leaf_index, not response order, must determine tree position")
}

func TestRecomputeBatchRootRejectsNonDenseLeafIndex(t *testing.T) {
	alg := notaryv1.HashAlgorithm_SHA_384
	l := leafRows(alg, 3)
	l[1].LeafIndex, l[2].LeafIndex = 2, 3 // gap at index 1
	_, err := recomputeBatchRoot(signedRootFor(alg, 0, 1), l[:2])
	assert.Error(t, err)
}
