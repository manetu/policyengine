//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

// This file implements step 1 (ordering): it puts the enumerated roots of a
// partition in chain order and flags a listing that does not ascend by
// notary_ts_to. See doc.go for the map of steps to files.

import (
	"context"
	"fmt"
)

// maxTieRun and maxTieRunBytes bound how many roots sharing one notary_ts_to,
// and how many bytes of them, the orderer holds to put them in chain order.
// A tie is itself a chain finding (notary_ts_to must strictly increase), so a
// run only arises from a damaged or hostile anchor; it is still put in chain
// order so the findings name the right roots. Beyond either bound the rest of
// the run keeps its incoming order and the chain checks report it. The byte bound matters
// because anyone able to write the anchor can plant many roots under one
// timestamp, and this buffer is outside the --max-memory budget.
const (
	maxTieRun      = 1024
	maxTieRunBytes = 16 << 20
)

// rootOrderer wraps a RootIterator with the two order checks the scan makes on
// the (unsigned) listing: it raises a chain finding when notary_ts_to goes
// backwards, and puts each run of roots sharing a notary_ts_to in chain order
// (prev_root_id), not the anchor's lexical root_id order. Only one run is held,
// so memory stays O(run), not O(window).
type rootOrderer struct {
	it        RootIterator
	partition int
	ps        *partitionScan

	buf     []EnumeratedRoot // the current run, in emission order
	pos     int
	pending *EnumeratedRoot // first root of the next run, read ahead
	err     error           // iterator error to surface after buf drains
	eof     bool
	lastTS  int64
	hasLast bool
}

// OrderRootsByChain wraps it so roots with equal notary_ts_to come out in
// prev_root_id chain order, exactly as the scan itself checks them, rather
// than in listing order (lexical root_id for ties on S3). Ordering findings
// are not recorded; it is for callers that re-read a window after the scan.
func OrderRootsByChain(it RootIterator, partition int) RootIterator {
	return newRootOrderer(it, partition, nil)
}

// Next implements RootIterator.
func (o *rootOrderer) Next(ctx context.Context) (EnumeratedRoot, bool, error) {
	return o.next(ctx)
}

func newRootOrderer(it RootIterator, partition int, ps *partitionScan) *rootOrderer {
	return &rootOrderer{it: it, partition: partition, ps: ps}
}

func (o *rootOrderer) Close() error { return o.it.Close() }

// rootTS is a root's signed notary_ts_to; a missing one is reported by the
// listing cross-check, so here it takes the previous root's value and never
// raises an ordering finding of its own.
func (o *rootOrderer) rootTS(r EnumeratedRoot) (int64, bool) {
	if ts := r.Root.GetNotaryTsTo(); ts != 0 {
		return ts, true
	}
	return o.lastTS, false
}

// next returns the next root in checked order; ok is false at the end.
func (o *rootOrderer) next(ctx context.Context) (EnumeratedRoot, bool, error) {
	if o.pos >= len(o.buf) {
		if o.err != nil {
			return EnumeratedRoot{}, false, o.err
		}
		if err := o.fillRun(ctx); err != nil {
			return EnumeratedRoot{}, false, err
		}
		if o.pos >= len(o.buf) {
			return EnumeratedRoot{}, false, o.err
		}
	}
	r := o.buf[o.pos]
	o.buf[o.pos] = EnumeratedRoot{} // do not pin the payload
	o.pos++
	return r, true, nil
}

// fillRun reads the next run of equal-notary_ts_to roots into buf. An iterator
// error after a partial run is held in o.err and surfaces once that run has
// been emitted, so findings on the roots before the error are not lost.
func (o *rootOrderer) fillRun(ctx context.Context) error {
	o.buf, o.pos = o.buf[:0], 0
	var first EnumeratedRoot
	switch {
	case o.pending != nil:
		first, o.pending = *o.pending, nil
	case o.eof:
		return nil
	default:
		r, ok, err := o.it.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			o.eof = true
			return nil
		}
		first = r
	}
	ts, hasTS := o.rootTS(first)
	if hasTS && o.hasLast && ts < o.lastTS {
		o.ps.add(Finding{
			Kind: KindChain, Partition: o.partition, RootID: first.RootID,
			Detail: fmt.Sprintf("roots are enumerated out of order: this root's notary_ts_to=%d follows a root with notary_ts_to=%d (the anchor's listing must ascend by notary_ts_to)", ts, o.lastTS),
		})
	}
	if hasTS {
		o.lastTS, o.hasLast = ts, true
	}
	o.buf = append(o.buf, first)
	held := len(first.Envelope)
	for len(o.buf) < maxTieRun && held < maxTieRunBytes && hasTS {
		r, ok, err := o.it.Next(ctx)
		if err != nil {
			o.err = err
			break
		}
		if !ok {
			o.eof = true
			break
		}
		if rts, rok := o.rootTS(r); !rok || rts != ts {
			o.pending = &r
			break
		}
		o.buf = append(o.buf, r)
		held += len(r.Envelope)
	}
	if len(o.buf) > 1 {
		if ordered := chainOrderRun(o.buf); ordered != nil {
			copy(o.buf, ordered)
		}
	}
	return nil
}

// chainOrderRun returns run reordered into a single prev_root_id chain, or nil
// when the run is not exactly one such chain.
func chainOrderRun(run []EnumeratedRoot) []EnumeratedRoot {
	byID := make(map[string]int, len(run))
	for i, r := range run {
		if _, dup := byID[r.RootID]; dup {
			return nil
		}
		byID[r.RootID] = i
	}
	next := make(map[string]int, len(run)) // predecessor id -> index of successor
	head := -1
	for i, r := range run {
		prevID := r.Root.GetPrevRootId()
		if _, inRun := byID[prevID]; inRun {
			if _, taken := next[prevID]; taken {
				return nil // fork
			}
			next[prevID] = i
			continue
		}
		if head != -1 {
			return nil // more than one chain start
		}
		head = i
	}
	if head == -1 {
		return nil // cycle
	}
	out := make([]EnumeratedRoot, 0, len(run))
	for cur := head; ; {
		out = append(out, run[cur])
		n, ok := next[run[cur].RootID]
		if !ok {
			break
		}
		cur = n
	}
	if len(out) != len(run) {
		return nil
	}
	return out
}
