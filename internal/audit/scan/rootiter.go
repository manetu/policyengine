//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"fmt"
)

// RootIterator streams one partition's roots in a window, in the anchor's
// listing order (ascending notary_ts_to). It is how the scan holds O(1) roots
// per partition however large the window is.
//
// Next returns the next root, or ok=false once the stream is exhausted. An
// error ends the stream; it may be one of the typed tamper-evidence errors
// (*AbsentPredecessorError, *ChainInconsistencyError), which the scan reports
// as a finding. Close releases the iterator's resources and is safe to call
// more than once, including after exhaustion or an error.
type RootIterator interface {
	Next(ctx context.Context) (root EnumeratedRoot, ok bool, err error)
	Close() error
}

// sliceRoots is a RootIterator over an in-memory slice.
type sliceRoots struct {
	roots []EnumeratedRoot
	pos   int
}

// SliceRoots returns a RootIterator over roots. It is for anchors and tests
// that already hold a (small) root list.
func SliceRoots(roots []EnumeratedRoot) RootIterator { return &sliceRoots{roots: roots} }

func (s *sliceRoots) Next(context.Context) (EnumeratedRoot, bool, error) {
	if s.pos >= len(s.roots) {
		return EnumeratedRoot{}, false, nil
	}
	r := s.roots[s.pos]
	s.pos++
	return r, true, nil
}

func (s *sliceRoots) Close() error { return nil }

// funcRoots adapts a pull function into a RootIterator.
type funcRoots struct {
	next   func(ctx context.Context) (EnumeratedRoot, bool, error)
	closed bool
	err    error
}

func (f *funcRoots) Next(ctx context.Context) (EnumeratedRoot, bool, error) {
	if f.closed || f.err != nil {
		return EnumeratedRoot{}, false, f.err
	}
	r, ok, err := f.next(ctx)
	if err != nil {
		f.err = err
		return EnumeratedRoot{}, false, err
	}
	if !ok {
		f.closed = true
	}
	return r, ok, nil
}

func (f *funcRoots) Close() error { f.closed = true; return nil }

// cappedRoots fails the stream with an error once it would yield more than max
// roots. It implements Config.MaxRoots: the cap is the caller's decision, so
// the anchors themselves enforce none.
type cappedRoots struct {
	RootIterator
	partition int
	max       int
	yielded   int
}

func (c *cappedRoots) Next(ctx context.Context) (EnumeratedRoot, bool, error) {
	r, ok, err := c.RootIterator.Next(ctx)
	if err != nil || !ok {
		return r, ok, err
	}
	c.yielded++
	if c.yielded > c.max {
		return EnumeratedRoot{}, false, fmt.Errorf("scan: partition %d has more than --max-roots (%d) roots in the window; narrow the window or raise --max-roots", c.partition, c.max)
	}
	return r, true, nil
}
