//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

const testNow = int64(2_000_000_000_000)

var algs = []notaryv1.HashAlgorithm{notaryv1.HashAlgorithm_SHA_384, notaryv1.HashAlgorithm_SHA_256}

func ring(t *testing.T, n *evidencetest.Notary) *Keyring {
	t.Helper()
	kr, err := NewKeyring(n.Pub)
	require.NoError(t, err)
	return kr
}

// oneBatch builds a three-record batch and its bundle.
func oneBatch(t *testing.T, alg notaryv1.HashAlgorithm) (*evidencetest.Notary, *evidencetest.Batch, *notaryv1.VerificationBundle) {
	t.Helper()
	n := evidencetest.NewNotary(7, alg)
	b := n.BuildBatch(evidencetest.BatchOpts{Partition: 2, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 10},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-b", "x"), Offset: 11},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-c", "x"), Offset: 14},
	)
	return n, b, evidencetest.NewBundle(b)
}

func run(t *testing.T, n *evidencetest.Notary, b *notaryv1.VerificationBundle, opts Options) Result {
	t.Helper()
	res, err := VerifyBundle(b, ring(t, n), testNow, opts)
	require.NoError(t, err)
	return res
}

// leafHash is the digest of recordPB under alg, which a test always supports.
func leafHash(t *testing.T, alg notaryv1.HashAlgorithm, recordPB []byte) []byte {
	t.Helper()
	h, err := Digest(alg, recordPB)
	require.NoError(t, err)
	return h
}

func clone(b *notaryv1.VerificationBundle) *notaryv1.VerificationBundle {
	return proto.Clone(b).(*notaryv1.VerificationBundle)
}
