//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// The record id IS part of the positioned leaf hash (format_version 2), so an id
// edited after sealing breaks the signed root (batch-density). A producer can
// still genuinely seal one id at several positions, and the scan must verify
// every leaf by leaf_index, never collapse leaves that share an id.
//
// Two different situations share the id, and they are kept apart:
//
//   - the same id with the SAME leaf hash at several positions is benign (a
//     producer that retries a failed write can seal one record twice): a note,
//     no finding, no change to the exit code;
//   - the same id with DIFFERENT leaf hashes is an anomaly (relabelling or
//     substitution): a finding, pinpointed, with a counter-example.
//
// Neither is the response-shape finding for a repeated id in the notary
// proxy's record-existence reply (KindExistenceResponse), which is about the
// proxy misbehaving, not about the sealed leaves.

// Two leaves share an id with different hashes; the stored row (served for the
// id) matches only one of them.
func TestScanDuplicateIDDivergentHashesIsFinding(t *testing.T) {
	// leaves 1 and 2 are sealed under one id; their content hashes differ
	kp, anchor, ns := setupCleanLabeledAlg(t, notaryv1.HashAlgorithm_SHA_384, map[int]string{1: idFor(0, 2)})
	ls := ns.leaves["root-0"]
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "findings: %+v", result.Findings)
	f := result.Findings[0]
	assert.Equal(t, KindRecordExistence, f.Kind)
	assert.Equal(t, ls[2].ID, f.RecordID)
	assert.Contains(t, f.Detail, "divergent")
	assert.Contains(t, f.Detail, "1, 2")
	assert.Equal(t, []int64{1, 2}, f.DivergentLeaves)
	require.NotNil(t, result.Pinpointed, "the anomaly is pinpointable, so it gets a counter-example")
	assert.Equal(t, f.RecordID, result.Pinpointed.RecordID)
}

// The anomaly is a finding even when the notary serves no row for the id at all.
func TestScanDuplicateIDDivergentHashesIsFindingEvenWhenTheRowIsOmitted(t *testing.T) {
	kp, anchor, ns := setupCleanLabeledAlg(t, notaryv1.HashAlgorithm_SHA_384, map[int]string{1: idFor(0, 2)})
	ls := ns.leaves["root-0"]
	ns.omit[ls[2].ID] = true
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	var divergent int
	for _, f := range result.Findings {
		if strings.Contains(f.Detail, "divergent") {
			divergent++
		}
	}
	assert.Equal(t, 1, divergent, "findings: %+v", result.Findings)
}

// Scenario 1: record R (leaf 0) is deleted from the record store and the leaf is
// sealed under R' (leaf 2)'s id. The Merkle recompute matches (the root was signed
// over that label); the old by-id check compared R' with itself and passed.
// (An id rewritten AFTER sealing does not get this far: see
// TestScanRelabelledLeafAfterSealingIsBatchDensity.)
func TestScanDeletedRecordWithIDRewrittenToLaterRecord(t *testing.T) {
	kp, anchor, ns := setupCleanLabeledAlg(t, notaryv1.HashAlgorithm_SHA_384, map[int]string{0: idFor(0, 2)})
	deleted := idFor(0, 0)
	delete(ns.existence, deleted) // R is gone from the record store; nothing serves its bytes
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	require.NotEmpty(t, result.Findings)
	assert.Contains(t, result.Findings[0].Detail, "0, 2")
}

// dupSetup builds one root of three leaves where leaves 0 and 2 carry the SAME
// record bytes (same id, same hash); returns the pieces a test needs.
func dupSetup(t *testing.T, alg notaryv1.HashAlgorithm) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	kp := genTestKeyPairAlg(t, alg)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)

	const dup = "rec-dup"
	leaves := make([]LeafRow, 3)
	positioned := make([][]byte, 3)
	for i := range leaves {
		id := dup
		if i == 1 {
			id = idFor(0, 1)
		}
		hash := kp.digest(recordPBFor(id))
		ph, err := verify.PositionedLeafHash(alg, 0, int64(i), uint64(i), 1000, hash, id)
		require.NoError(t, err)
		positioned[i] = ph
		leaves[i] = LeafRow{ID: id, Seq: int64(i), LeafIndex: int64(i), LeafHashB64: auditcore.B64URLEncode(hash)}
	}
	rootHash, err := auditcore.Root(auditcore.BuildTree(alg, positioned))
	require.NoError(t, err)
	root := buildSignedRoot(t, kp, rootHash, 0, 1, 3, 0, 2, 1000, "", nil)
	anchor.windows[0] = []EnumeratedRoot{rootAs("root-0", root)}
	anchor.heads[0] = &AnchorPointer{RootID: "root-0", ToSeq: 2}
	ns.leaves["root-0"] = leaves
	return kp, anchor, ns
}

// A legitimate retry: the same id sealed at two positions with an identical leaf
// hash is benign. It is reported as a note, leaves the exit code alone, and the
// record is fetched and content-checked once, not once per position.
func TestScanDuplicateIDIdenticalHashIsANoteNotAFinding(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp, anchor, ns := dupSetup(t, alg)
			result := scanForExistence(t, kp, anchor, ns)
			assert.Equal(t, 0, result.ExitCode, fmt.Sprintf("findings: %+v", result.Findings))
			assert.Empty(t, result.Findings)
			assert.Equal(t, 3, result.LeavesCensused, "leaves are counted as positions")
			assert.Equal(t, 2, result.RecordsContentVerified, "the repeated record is content-verified once, not as two distinct records")
			var noted bool
			for _, n := range result.Notes {
				if strings.Contains(n, `"rec-dup"`) && strings.Contains(n, "appears at 2 positions") && strings.Contains(n, "identical content") {
					noted = true
					assert.Contains(t, n, "offsets 0, 2")
				}
			}
			assert.True(t, noted, "notes: %v", result.Notes)
		})
	}
}

// With content verification off the benign duplicate is still only a note.
func TestScanDuplicateIDIdenticalHashWithSkipContent(t *testing.T) {
	kp, anchor, ns := dupSetup(t, notaryv1.HashAlgorithm_SHA_384)
	result := scanClean(t, ns, kp, anchor, func(c *Config) { c.SkipContent = true })
	assert.Equal(t, 0, result.ExitCode)
	assert.Empty(t, result.Findings)
}

// The proxy answering one id twice is a different problem from one record being
// sealed twice: it stays its own finding kind, whatever the leaves say.
func TestScanRepeatedExistenceRowIsDistinctFromDuplicateLeaves(t *testing.T) {
	kp, anchor, ns := dupSetup(t, notaryv1.HashAlgorithm_SHA_384)
	ns.duplicate["rec-dup"] = true // the reply carries the row twice
	result := scanForExistence(t, kp, anchor, ns)
	assert.Equal(t, 2, result.ExitCode)
	require.Len(t, result.Findings, 1, "%+v", result.Findings)
	assert.Equal(t, KindExistenceResponse, result.Findings[0].Kind)
	assert.Contains(t, result.Findings[0].Detail, "duplicate row")
}

// The counter-example for the anomaly carries every divergent leaf, each with
// its genuine inclusion proof; the offline verifier fails it.
func TestCounterExampleForDivergentDuplicateIDCarriesBothLeaves(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp, anchor, ns := setupCleanLabeledAlg(t, alg, map[int]string{1: idFor(0, 2)})
			useRealRootIDs(t, kp, anchor, ns)
			result := scanForExistence(t, kp, anchor, ns)
			require.NotNil(t, result.Pinpointed)
			finding := *result.Pinpointed
			require.Equal(t, []int64{1, 2}, finding.DivergentLeaves)

			root := anchor.windows[0][0]
			records, err := BuildCounterExampleRecords(context.Background(), ns.client(), finding, root)
			require.NoError(t, err)
			require.Len(t, records, 2, "both positions' leaves are bundled")
			for i, r := range records {
				assert.Equal(t, finding.RecordID, r.RecordId)
				assert.Equal(t, uint64(i+1), r.Proof.LeafIndex)
				assert.Equal(t, alg, r.HashAlg)
				assert.NotEmpty(t, r.Proof.AuditPath)
			}
			assert.NotEqual(t, records[0].LeafHash, records[1].LeafHash, "the leaves differ: that is the anomaly")

			bundle, err := BuildCounterExampleBundle(finding, root, nil, fakeAnchorRef(root), records)
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "dup.mpeb")
			require.NoError(t, WriteCounterExampleBundle(path, bundle))

			vr, err := verify.VerifyBundle(readBackBundle(t, path), kp.ring, 2000, verify.Options{})
			require.NoError(t, err)
			assert.Equal(t, 1, vr.ExitCode)
			require.Len(t, vr.Records, 2)
			// Only one record is stored per id, so the leaf the stored bytes do not
			// reproduce is bundled without record_pb and cannot verify; the leaf they
			// do reproduce verifies, with its proof, on its own.
			assert.True(t, vr.RootSigOK)
			assert.Equal(t, verify.StatusTampered, vr.Records[0].Status, "%+v", vr.Records[0])
			assert.Equal(t, verify.StatusVerified, vr.Records[1].Status, "%+v", vr.Records[1])
		})
	}
}

// The id is bound into the signed leaf: relabelling a served leaf after the root
// was sealed (the delete-and-rewrite-the-id attack) no longer needs the record-store
// cross-check to be noticed. The recomputed batch root stops matching the anchored
// one, and nothing is trusted past that.
func TestScanRelabelledLeafAfterSealingIsBatchDensity(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp, anchor, ns := setupCleanAlg(t, alg)
			ns.leaves["root-0"][0].ID = idFor(0, 2) // rewrite R's id to R''s, as in the scenario above
			result := scanForExistence(t, kp, anchor, ns)
			assert.Equal(t, 2, result.ExitCode)
			require.Len(t, result.Findings, 1, "findings: %+v", result.Findings)
			assert.Equal(t, KindBatchDensity, result.Findings[0].Kind)
		})
	}
}
