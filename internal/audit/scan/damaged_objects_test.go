//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Damaged or planted objects in the anchor are tamper evidence, so they are
// findings: they must not end the scan with an infrastructure error (exit 3),
// which would hide the tampering and stop the rest of the scan.

// A root object that is not an envelope at all is a root-signature finding, and
// the roots after it are still examined.
func TestScanUndecodableRootObjectIsAFindingAndScanGoesOn(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	bad := decodeRootEnvelope("root-0", []byte{0xff, 0xff, 0xff})
	anchor.windows[0][0] = bad

	res, err := Scan(context.Background(), tamperCfg(kp, anchor, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	sig := findingsOfKind(res, KindRootSignature)
	require.NotEmpty(t, sig, "%+v", res.Findings)
	assert.Equal(t, "root-0", sig[0].RootID)
	require.Len(t, res.Partitions, 1)
	assert.Equal(t, len(anchor.windows[0]), res.Partitions[0].RootsWalked, "every root in the window is still walked")
}

// strayKeyAnchor lists an object under roots/ whose key is not a root key, as
// the S3 listing does for a planted or renamed object.
type strayKeyAnchor struct {
	*fakeAnchorClient
	inWindow, trailing bool
}

func strayKeyErr() error {
	return fmt.Errorf("s3: listing: %w: %q: expected <19-digit-ts>-<root_id>.pb", ErrMalformedRootKey, "roots/0/stray")
}

func (a strayKeyAnchor) EnumerateRootsInWindow(ctx context.Context, p int, from, to int64) (RootIterator, error) {
	if a.inWindow {
		return nil, strayKeyErr()
	}
	return a.fakeAnchorClient.EnumerateRootsInWindow(ctx, p, from, to)
}

func (a strayKeyAnchor) FirstRootAtOrAfter(ctx context.Context, p int, ts int64) (*EnumeratedRoot, error) {
	if a.trailing {
		return nil, strayKeyErr()
	}
	return a.fakeAnchorClient.FirstRootAtOrAfter(ctx, p, ts)
}

func TestScanStrayRootKeyIsAFindingNotAnError(t *testing.T) {
	for name, tc := range map[string]struct{ inWindow, trailing bool }{
		"while enumerating the window":  {inWindow: true},
		"while looking past the window": {trailing: true},
	} {
		t.Run(name, func(t *testing.T) {
			kp, anchor, ns := setupClean(t)
			cfg := tamperCfg(kp, strayKeyAnchor{anchor, tc.inWindow, tc.trailing}, ns)
			res, err := Scan(context.Background(), cfg)
			require.NoError(t, err)
			assert.Equal(t, 2, res.ExitCode)
			lm := findingsOfKind(res, KindListingMismatch)
			require.Len(t, lm, 1, "%+v", res.Findings)
			assert.Contains(t, lm[0].Detail, "not a root key")
		})
	}
}

// fetchStrayAnchor makes every FetchRoot hit a stray object under roots/, as the
// S3 lookup does when one sits anywhere in the partition's prefix, inside the
// window or not.
type fetchStrayAnchor struct{ *fakeAnchorClient }

func (a fetchStrayAnchor) FetchRoot(context.Context, int, string) (*EnumeratedRoot, error) {
	return nil, strayKeyErr()
}

// A stray object must not turn a verdict into an error (exit 3) on the
// head cross-check, the edge walks or the partition-count probe: anyone able to
// write to the bucket could otherwise block every scan.
func TestScanStrayKeyDuringRootLookupIsAFindingNotAnError(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	res, err := Scan(context.Background(), tamperCfg(kp, fetchStrayAnchor{anchor}, ns))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	lm := findingsOfKind(res, KindListingMismatch)
	require.NotEmpty(t, lm, "%+v", res.Findings)
	assert.Contains(t, lm[0].Detail, "not a root key")
}

// With --skip-content no row carries content, so an oversized one has been
// padded or substituted. It is a finding; without --skip-content the content
// check reports it instead, and exactly once.
func TestCheckFoundRowOversizedRow(t *testing.T) {
	leaf := LeafRow{ID: "rec-1", Seq: 7, LeafIndex: 3, LeafHashB64: "AAAA"}
	lg := groupLeavesByID([]LeafRow{leaf})
	root := EnumeratedRoot{RootID: "root-1", Root: &notaryv1.SignedRoot{HashAlg: notaryv1.HashAlgorithm_SHA_384}}
	row := RecordExistenceRow{ID: "rec-1", Found: true, Oversized: true}

	for name, tc := range map[string]struct {
		skipContent bool
		kind        FindingKind
	}{
		"content skipped":  {true, KindExistenceResponse},
		"content verified": {false, KindRecordContent},
	} {
		t.Run(name, func(t *testing.T) {
			col := newFindingCollector(nil, 0)
			ps := &partitionScan{partition: 0, col: col}
			checkFoundRow(Config{SkipContent: tc.skipContent}, 0, ps, root, lg, row)
			require.Equal(t, 1, col.count(), "%+v", col.kept)
			assert.Equal(t, tc.kind, col.kept[0].Kind)
			assert.Equal(t, "rec-1", col.kept[0].RecordID)
		})
	}
}
