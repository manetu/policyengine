//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// unfilteredAnchor enumerates every root of a partition regardless of the
// requested window, simulating unsigned listing data (S3 keys / the immudb
// discovery index) that places a root under a window its signed
// notary_ts_to does not belong to.
type unfilteredAnchor struct{ *fakeAnchorClient }

func (u unfilteredAnchor) EnumerateRootsInWindow(_ context.Context, partition int, _, _ int64) (RootIterator, error) {
	return SliceRoots(u.windows[partition]), nil
}

func listingFindings(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Kind == "listing-mismatch" {
			out = append(out, f)
		}
	}
	return out
}

var listingTiers = []string{"s3:test-bucket", "immudb:test-ledger"}

func TestScanListingMatchIsNotAFinding(t *testing.T) {
	for _, tier := range listingTiers {
		t.Run(tier, func(t *testing.T) {
			kp, anchor, ns := setupClean(t)
			anchor.tier = tier
			result, err := Scan(context.Background(), Config{
				Partitions: []int{0}, FromTS: 0, ToTS: 10000,
				Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
			})
			require.NoError(t, err)
			assert.Empty(t, listingFindings(result.Findings))
		})
	}
}

func TestScanRootListedUnderWrongPartitionIsFinding(t *testing.T) {
	for _, tier := range listingTiers {
		t.Run(tier, func(t *testing.T) {
			kp, anchor, ns := setupClean(t)
			anchor.tier = tier
			// A validly signed partition-1 root presented under partition 0.
			b := buildBatch(t, kp, 1, 2, 0, 3, 1000, "", nil)
			anchor.windows[0] = []EnumeratedRoot{rootAs("root-x", b.root)}
			anchor.heads[0] = nil
			ns.leaves["root-x"] = b.leaves

			result, err := Scan(context.Background(), Config{
				Partitions: []int{0}, FromTS: 0, ToTS: 10000,
				Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
			})
			require.NoError(t, err)
			assert.Equal(t, 2, result.ExitCode)
			lf := listingFindings(result.Findings)
			require.Len(t, lf, 1)
			assert.Equal(t, 0, lf[0].Partition)
			assert.Equal(t, "root-x", lf[0].RootID)
			assert.Contains(t, lf[0].Detail, "partition")
		})
	}
}

func TestScanRootListedUnderWrongWindowIsFinding(t *testing.T) {
	for _, tier := range listingTiers {
		t.Run(tier, func(t *testing.T) {
			kp, anchor, ns := setupClean(t)
			anchor.tier = tier
			// Window [0,1500) contains only root-0 (ts 1000); the unsigned
			// listing also hands back root-1, signed at ts 2000.
			result, err := Scan(context.Background(), Config{
				Partitions: []int{0}, FromTS: 0, ToTS: 1500,
				Anchor: unfilteredAnchor{anchor}, Notary: ns.client(), NotaryPubKey: kp.ring,
			})
			require.NoError(t, err)
			assert.Equal(t, 2, result.ExitCode)
			lf := listingFindings(result.Findings)
			require.Len(t, lf, 1)
			assert.Equal(t, "root-1", lf[0].RootID)
			assert.Contains(t, lf[0].Detail, "notary_ts_to")
		})
	}
}

func TestScanRootMissingSignedPartitionOrTimestampIsFinding(t *testing.T) {
	// A root whose signed partition differs, or whose notary_ts_to is absent
	// (zero), is a mismatch against partition 0 and the window [0,10).
	assert.NotEmpty(t, listingMismatchDetail(&notaryv1.SignedRoot{Partition: 1, NotaryTsTo: 5}, 0, 0, 10))
	assert.NotEmpty(t, listingMismatchDetail(&notaryv1.SignedRoot{Partition: 0}, 0, 1, 10))
	assert.Empty(t, listingMismatchDetail(&notaryv1.SignedRoot{Partition: 0, NotaryTsTo: 5}, 0, 0, 10))
}
