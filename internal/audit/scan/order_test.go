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

// The orderer buffers the roots that share one notary_ts_to, and anyone who can
// write the anchor can plant many of them. The buffer is bounded; roots beyond
// the bound still come out, in incoming order, and none is dropped.
func TestRootOrdererBoundsATieRunWithoutDroppingRoots(t *testing.T) {
	n := maxTieRun + 50
	roots := make([]EnumeratedRoot, n)
	for i := range roots {
		roots[i] = EnumeratedRoot{
			RootID: fmt.Sprintf("r%05d", i),
			Root:   &notaryv1.SignedRoot{NotaryTsTo: 5000},
		}
	}
	it := OrderRootsByChain(SliceRoots(roots), 0)
	for i := 0; i < n; i++ {
		r, ok, err := it.Next(context.Background())
		require.NoError(t, err)
		require.True(t, ok, "root %d missing", i)
		assert.Equal(t, roots[i].RootID, r.RootID)
	}
	_, ok, err := it.Next(context.Background())
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestRootOrdererBoundsATieRunByBytes(t *testing.T) {
	big := make([]byte, maxTieRunBytes/2+1)
	roots := []EnumeratedRoot{
		{RootID: "a", Envelope: big, Root: &notaryv1.SignedRoot{NotaryTsTo: 5000}},
		{RootID: "b", Envelope: big, Root: &notaryv1.SignedRoot{NotaryTsTo: 5000}},
		{RootID: "c", Envelope: big, Root: &notaryv1.SignedRoot{NotaryTsTo: 5000}},
	}
	o := newRootOrderer(SliceRoots(roots), 0, nil)
	_, ok, err := o.Next(context.Background())
	require.NoError(t, err)
	require.True(t, ok)
	assert.LessOrEqual(t, len(o.buf), 2, "the run is cut once its bytes pass the bound")
}
