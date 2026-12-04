//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// dupBundle seals record id "dup" twice (a producer retry lands at two offsets)
// plus one unrelated record, with the second copy's content chosen by tag2.
func dupBundle(t *testing.T, alg notaryv1.HashAlgorithm, tag2 string) (*evidencetest.Notary, *notaryv1.VerificationBundle) {
	t.Helper()
	n := evidencetest.NewNotary(7, alg)
	b := n.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("dup", "same"), Offset: 5},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("other", "x"), Offset: 6},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("dup", tag2), Offset: 7},
	)
	return n, evidencetest.NewBundle(b)
}

func TestDuplicateIDSameLeafHashIsBenign(t *testing.T) {
	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			n, b := dupBundle(t, alg, "same")
			res := run(t, n, b, Options{})

			assert.Equal(t, 0, res.ExitCode, "an identical duplicate must not change the exit code")
			assert.Equal(t, SetComplete, res.SetStatus)
			for _, r := range res.Records {
				assert.Equal(t, StatusVerified, r.Status, r.Detail)
			}
			require.Len(t, res.Informational(), 1)
			assert.Empty(t, res.Conflicts())
			d := res.Informational()[0]
			assert.Equal(t, "dup", d.RecordID)
			assert.True(t, d.Identical)
			require.Len(t, d.Positions, 2)
			assert.EqualValues(t, 5, d.Positions[0].Offset)
			assert.EqualValues(t, 7, d.Positions[1].Offset)
			// totals count the id once: three leaves, two distinct records
			assert.Len(t, res.Records, 3)
			assert.Equal(t, 2, res.DistinctRecords)
			assert.Empty(t, res.DuplicateRequested)
		})
	}
}

func TestDuplicateIDDifferentLeafHashIsAnAnomaly(t *testing.T) {
	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			n, b := dupBundle(t, alg, "different")
			res := run(t, n, b, Options{})

			assert.Equal(t, 1, res.ExitCode)
			assert.Equal(t, SetIncomplete, res.SetStatus)
			require.Len(t, res.Conflicts(), 1)
			assert.Empty(t, res.Informational())
			c := res.Conflicts()[0]
			assert.Equal(t, "dup", c.RecordID)
			require.Len(t, c.Positions, 2, "the counter-example carries both leaves")
			assert.NotEqual(t, c.Positions[0].LeafHash, c.Positions[1].LeafHash)
			// both occurrences fail, the unrelated record still verifies
			assert.Equal(t, StatusTampered, res.Records[0].Status)
			assert.Equal(t, StatusVerified, res.Records[1].Status)
			assert.Equal(t, StatusTampered, res.Records[2].Status)
			assert.Contains(t, res.Records[0].Detail, "different leaf hashes")
		})
	}
}

func TestDuplicateIDAcrossRoots(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	a := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_000_000}, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("dup", "same"), Offset: 1})
	b := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: 1_900_000_001_000, PrevRootID: a.RootID, PrevRootHash: a.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("dup", "same"), Offset: 2})
	res := run(t, n, evidencetest.NewBundle(a, b), Options{})
	assert.Equal(t, 0, res.ExitCode)
	require.Len(t, res.Informational(), 1)
	assert.Equal(t, 1, res.DistinctRecords)
}

// The two duplicate cases are different findings: an id repeated in the unsigned
// requested_ids is not an evidence duplicate and the verifier says which fired.
func TestRepeatedRequestedIDIsASeparateFinding(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.RequestedIds = []string{"rec-a", "rec-b", "rec-c", "rec-a"}
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, []string{"rec-a"}, res.DuplicateRequested)
	assert.Empty(t, res.Duplicates, "no evidence duplicate fired")
	assert.Empty(t, res.MissingRequested)

	// and the reverse: an evidence duplicate does not raise the requested one
	n2, b2 := dupBundle(t, notaryv1.HashAlgorithm_SHA_384, "same")
	b2.RequestedIds = []string{"dup", "other"}
	res = run(t, n2, b2, Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Empty(t, res.DuplicateRequested)
	assert.Len(t, res.Informational(), 1)
}

func TestExpectedRecordSatisfiedByEitherDuplicateLeaf(t *testing.T) {
	n, b := dupBundle(t, notaryv1.HashAlgorithm_SHA_384, "same")
	assert.Equal(t, 0, run(t, n, b, Options{ExpectedRecordID: "dup"}).ExitCode)
}

// SetStatus and ExitCode are one verdict: a requested_ids mismatch fails the
// bundle, so it must not read as complete.
func TestSetStatusAgreesWithExitCode(t *testing.T) {
	n, _, b := oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	b.RequestedIds = []string{"rec-a", "rec-b", "rec-zzz"}
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	assert.Equal(t, SetIncomplete, res.SetStatus)

	n, _, b = oneBatch(t, notaryv1.HashAlgorithm_SHA_384)
	res = run(t, n, b, Options{})
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, SetComplete, res.SetStatus)
}

// A hostile bundle may repeat one record id many times with different content;
// the failure detail stays small however many occurrences there are.
func TestManyConflictingDuplicatesHaveBoundedDetail(t *testing.T) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	leaves := make([]evidencetest.Leaf, 0, 200)
	for i := 0; i < 200; i++ {
		leaves = append(leaves, evidencetest.Leaf{RecordPB: evidencetest.RecordPB("dup", string(rune('a'+i%26))+string(rune('A'+i/26))), Offset: int64(i)})
	}
	b := evidencetest.NewBundle(n.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: 1_900_000_000_000}, leaves...))
	res := run(t, n, b, Options{})
	assert.Equal(t, 1, res.ExitCode)
	require.Len(t, res.Conflicts(), 1)
	assert.Len(t, res.Conflicts()[0].Positions, 200, "the full set stays available to callers")
	for _, r := range res.Records {
		assert.Equal(t, StatusTampered, r.Status)
		assert.Contains(t, r.Detail, "and 192 more")
		assert.Less(t, len(r.Detail), 4000)
	}
}
