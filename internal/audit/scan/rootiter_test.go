//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCappedRoots(t *testing.T) {
	roots := []EnumeratedRoot{{RootID: "a"}, {RootID: "b"}, {RootID: "c"}}

	// At the cap: all roots pass.
	got, err := CollectRoots(context.Background(), &cappedRoots{RootIterator: SliceRoots(roots), partition: 3, max: 3})
	require.NoError(t, err)
	assert.Len(t, got, 3)

	// Over the cap: an error, never a silent truncation.
	_, err = CollectRoots(context.Background(), &cappedRoots{RootIterator: SliceRoots(roots), partition: 3, max: 2})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--max-roots (2)")
}

// CollectRoots drains it into a slice and closes it. It loads the whole
// window, so it is for tests and small, bounded windows only.
func CollectRoots(ctx context.Context, it RootIterator) ([]EnumeratedRoot, error) {
	defer func() { _ = it.Close() }()
	var out []EnumeratedRoot
	for {
		r, ok, err := it.Next(ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			return out, nil
		}
		out = append(out, r)
	}
}
