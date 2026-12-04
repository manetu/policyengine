//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func fakeAnchorRef(root EnumeratedRoot) *notaryv1.AnchorRef {
	ref, _ := newFakeAnchorClient().AnchorRef(context.Background(), root)
	return ref
}

// TestCounterExampleBundleForMissingRecordRoundTrips is the acceptance
// criterion: a counter-example bundle for a step-8 (record-existence)
// discrepancy is a genuine verification bundle, independently re-verifiable via
// mpe audit bundle verify -- here, directly against pkg/audit/verify (the same engine
// `mpe audit bundle verify` runs). The bundle names the missing record in
// requested_ids and carries the signed root as sealing evidence, so the
// correct, honest verdict is TAMPERED (exit 1) -- not a parse/structural
// rejection, and never a false VERIFIED.
func TestCounterExampleBundleForMissingRecordRoundTrips(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp := genTestKeyPairAlg(t, alg)
			b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil)
			id, err := verify.ComputeRootID(b1.root.root)
			require.NoError(t, err)
			root := rootAs(id, b1.root)

			finding := Finding{
				Kind: "record-existence", Partition: 0, RootID: id,
				Offset: int64Ptr(1), LeafIndex: int64Ptr(1), RecordID: b1.leaves[1].ID,
				Detail: "record is absent from the record store but still inside the retention window",
			}
			bundle, err := BuildCounterExampleBundle(finding, root, nil, fakeAnchorRef(root), nil)
			require.NoError(t, err)

			path := filepath.Join(t.TempDir(), "counter-example.mpeb")
			require.NoError(t, WriteCounterExampleBundle(path, bundle))

			result, err := verify.VerifyBundle(readBackBundle(t, path), kp.ring, 2000, verify.Options{})
			require.NoError(t, err, "a counter-example bundle must be structurally accepted by mpe audit bundle verify, never a parse rejection")
			assert.Equal(t, 1, result.ExitCode, "a sealed record that is absent must fail the re-check")
			assert.Equal(t, []string{finding.RecordID}, result.MissingRequested)
			assert.True(t, result.RootSigOK, "the root is the genuine signed envelope as the anchor holds it")
			assert.Empty(t, result.Records)
		})
	}
}

func TestCounterExampleBundleNamesTheMissingRecord(t *testing.T) {
	kp := genTestKeyPair(t)
	b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil)
	root := rootAs("root-0", b1.root)
	finding := Finding{
		Kind: "record-existence", Partition: 0, RootID: "root-0",
		Offset: int64Ptr(1), LeafIndex: int64Ptr(1), RecordID: "rec-gone",
	}

	bundle, err := BuildCounterExampleBundle(finding, root, nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"rec-gone"}, bundle.GetRequestedIds())
	assert.Equal(t, verify.BundleType, bundle.GetType())
	assert.Equal(t, uint32(verify.SupportedSchemaMajor), bundle.GetSchemaMajor())
	assert.Equal(t, map[string][]byte{"root-0": root.Envelope}, bundle.GetSignedRoots())
	assert.Empty(t, bundle.GetRecords())
	assert.NoError(t, verify.CheckBundleGate(bundle))
}

func TestCounterExampleBundleWithoutRecordIDOmitsTheField(t *testing.T) {
	kp := genTestKeyPair(t)
	b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil)
	root := rootAs("root-0", b1.root)
	// A batch-density finding is about a batch, not one missing record.
	finding := Finding{Kind: "batch-density", Partition: 0, RootID: "root-0", Offset: int64Ptr(0), LeafIndex: int64Ptr(0)}

	bundle, err := BuildCounterExampleBundle(finding, root, nil, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, bundle.GetRequestedIds())
}

// TestCounterExampleBundleForBatchDensityMismatchRoundTrips covers the other
// pinpoint shape (a step-7 finding): the leaf list that failed to recompute is
// untrusted, so no record is embedded. The bundle must still round-trip (no
// parse error) and never read as a clean VERIFIED bundle -- the honest verdict
// for "this batch's claimed density does not match its anchor-fetched root".
func TestCounterExampleBundleForBatchDensityMismatchRoundTrips(t *testing.T) {
	kp := genTestKeyPair(t)
	b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil)
	root := rootAs("root-0", b1.root)
	finding := Finding{
		Kind: "batch-density", Partition: 0, RootID: "root-0",
		Detail: "recomputed Merkle root from /leaves does not match the anchor-fetched root_hash",
	}
	bundle, err := BuildCounterExampleBundle(finding, root, nil, fakeAnchorRef(root), nil)
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "counter-example-density.mpeb")
	require.NoError(t, WriteCounterExampleBundle(path, bundle))
	result, err := verify.VerifyBundle(readBackBundle(t, path), kp.ring, 2000, verify.Options{})
	require.NoError(t, err, "a counter-example bundle must be structurally accepted by mpe audit bundle verify, never a parse rejection")
	assert.NotEqual(t, 0, result.ExitCode, "a batch-density counter-example must never read as a clean VERIFIED bundle")
}

func TestBuildCounterExampleBundleRejectsWrongKind(t *testing.T) {
	root := EnumeratedRoot{RootID: "root-0", Root: &notaryv1.SignedRoot{}}
	_, err := BuildCounterExampleBundle(Finding{Kind: "chain", RootID: "root-0"}, root, nil, nil, nil)
	assert.Error(t, err)
}

func TestBuildCounterExampleBundleRejectsRootMismatch(t *testing.T) {
	kp := genTestKeyPair(t)
	root := rootAs("root-0", buildBatch(t, kp, 0, 1, 0, 2, 1000, "", nil).root)
	_, err := BuildCounterExampleBundle(Finding{Kind: "batch-density", RootID: "root-9"}, root, nil, nil, nil)
	assert.Error(t, err)
}

// A predecessor is just another signed_roots entry, embedded only when the
// root's own prev_root_id names it.
func TestBuildCounterExampleBundleEmbedsPrevSignedRootOnMatch(t *testing.T) {
	kp := genTestKeyPair(t)
	b1 := buildBatch(t, kp, 0, 1, 0, 2, 1000, "", nil)
	b2 := buildBatch(t, kp, 0, 1, 2, 2, 2000, "root-0", b1.root.hash())
	prev, cur := rootAs("root-0", b1.root), rootAs("root-1", b2.root)

	finding := Finding{Kind: "record-existence", RootID: "root-1", Offset: int64Ptr(2), LeafIndex: int64Ptr(0), RecordID: "x"}
	bundle, err := BuildCounterExampleBundle(finding, cur, &prev, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"root-0": prev.Envelope, "root-1": cur.Envelope}, bundle.GetSignedRoots())

	unrelated := rootAs("root-z", b1.root)
	bundle, err = BuildCounterExampleBundle(finding, cur, &unrelated, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"root-1": cur.Envelope}, bundle.GetSignedRoots(), "a root that is not the named predecessor is not embedded")
}

func TestCounterExampleBundleCarriesTheAnchorRef(t *testing.T) {
	kp := genTestKeyPair(t)
	root := rootAs("root-0", buildBatch(t, kp, 0, 1, 0, 2, 1000, "", nil).root)
	ref := fakeAnchorRef(root)
	bundle, err := BuildCounterExampleBundle(Finding{Kind: "batch-density", RootID: "root-0"}, root, nil, ref, nil)
	require.NoError(t, err)
	require.Len(t, bundle.GetAnchorRefs()["root-0"].GetRefs(), 1)
	assert.True(t, proto.Equal(ref, bundle.GetAnchorRefs()["root-0"].GetRefs()[0]))
}

func int64Ptr(v int64) *int64 { return &v }

func readBackBundle(t *testing.T, path string) *notaryv1.VerificationBundle {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	b, err := verify.DecodeBundle(data)
	require.NoError(t, err)
	return b
}

func TestWriteCounterExampleBundleRefusesToOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ce.mpeb")
	require.NoError(t, os.WriteFile(path, []byte("prior evidence"), 0o600))
	err := WriteCounterExampleBundle(path, &notaryv1.VerificationBundle{Type: verify.BundleType})
	require.Error(t, err)
	got, rerr := os.ReadFile(path)
	require.NoError(t, rerr)
	assert.Equal(t, "prior evidence", string(got))
}

func TestEncodeCounterExampleBundleIsDeterministic(t *testing.T) {
	kp := genTestKeyPair(t)
	root := rootAs("root-0", buildBatch(t, kp, 0, 1, 0, 2, 1000, "", nil).root)
	finding := Finding{Kind: "batch-density", RootID: "root-0"}
	b, err := BuildCounterExampleBundle(finding, root, nil, fakeAnchorRef(root), nil)
	require.NoError(t, err)
	a1, err := EncodeCounterExampleBundle(b)
	require.NoError(t, err)
	a2, err := EncodeCounterExampleBundle(b)
	require.NoError(t, err)
	assert.Equal(t, a1, a2)
	_, err = verify.DecodeBundle(a1)
	assert.NoError(t, err)
}

// A response-shape finding has no sealed record to prove absent: the builder
// refuses it rather than emit a bundle that misstates the root.
func TestBuildCounterExampleBundleRefusesExistenceResponseFinding(t *testing.T) {
	kp := genTestKeyPair(t)
	root := rootAs("r", buildSignedRoot(t, kp, kp.placeholder(), 0, 1, 1, 0, 0, 100, "", nil))
	_, err := BuildCounterExampleBundle(Finding{Kind: "existence-response", Partition: 0, RootID: "r", RecordID: "x"}, root, nil, nil, nil)
	if err == nil {
		t.Fatal("an existence-response finding must not produce a counter-example bundle")
	}
}

// WriteCounterExampleBundle writes the serialized bundle to path, exclusively.
func WriteCounterExampleBundle(path string, bundle *notaryv1.VerificationBundle) error {
	data, err := EncodeCounterExampleBundle(bundle)
	if err != nil {
		return fmt.Errorf("scan: write-counter-example-bundle: encode failed: %w", err)
	}
	// O_EXCL: never clobber an earlier counter-example; it is evidence.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- CLI intentionally writes to the user-provided path
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("scan: write-counter-example-bundle: %s already exists; refusing to overwrite prior evidence (move it or choose another --output)", path)
		}
		return fmt.Errorf("scan: write-counter-example-bundle: write failed: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("scan: write-counter-example-bundle: write failed: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("scan: write-counter-example-bundle: write failed: %w", err)
	}
	return nil
}
