//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"strconv"
)

// This file is part of the immudb anchor client: the window enumeration stream,
// which merges the untrusted discovery index with the signed prev_root_id chain,
// and the trailing-edge lookup.

// immudbMaxChainWalkSteps bounds how many backward prev_root_id hops the
// chain-walk fallback (recoverChainGaps) will take to repair a single
// detected gap between the SQL-derived discovery-index enumeration and
// AnchorHead/a neighboring root's own claimed predecessor. Exceeding it is an
// error rather than a silent truncation. It is a var so tests can lower it.
var immudbMaxChainWalkSteps = 1_000_000

// chainWalkCapKey carries the budget-derived chain-walk step cap from the scan
// to an anchor client through the context EnumerateRootsInWindow receives, so
// the AnchorClient interface needs no memory-budget parameter.
type chainWalkCapKey struct{}

// withChainWalkCap returns ctx carrying a chain-walk step cap (see
// immudbChainWalkCap).
func withChainWalkCap(ctx context.Context, steps int) context.Context {
	return context.WithValue(ctx, chainWalkCapKey{}, steps)
}

// headAuthFunc is the scan's decision on whether an anchor head can be trusted as
// the notary's attestation: it returns why not, or "" when it can. The scan
// supplies headAuthDetail bound to its own Config (the pinned notary keys and the
// trusted clock), so enumeration applies exactly the checks the scan does.
type headAuthFunc func(head *AnchorPointer) string

// headAuthKey carries a headAuthFunc from the scan to an anchor client through
// the context EnumerateRootsInWindow receives, like chainWalkCapKey, so the
// client holds no second copy of the pinned keys or the clock.
type headAuthKey struct{}

// withHeadAuth returns ctx carrying the scan's head authenticity decision.
func withHeadAuth(ctx context.Context, f headAuthFunc) context.Context {
	return context.WithValue(ctx, headAuthKey{}, f)
}

// headAuthFrom returns the head authenticity decision carried by ctx, or nil.
func headAuthFrom(ctx context.Context) headAuthFunc {
	f, _ := ctx.Value(headAuthKey{}).(headAuthFunc)
	return f
}

// immudbChainWalkCap is the effective step cap for one walk: the
// immudbMaxChainWalkSteps ceiling, lowered to what the memory budget affords.
// Each step holds an id in the walk's visited set and in its gap list, about
// chainWalkStepBytes together, none of which MaxMemoryBytes otherwise counts.
// The second result reports whether the budget (not the ceiling) set the cap.
func immudbChainWalkCap(ctx context.Context) (limit int, byBudget bool) {
	limit = immudbMaxChainWalkSteps
	if n, ok := ctx.Value(chainWalkCapKey{}).(int); ok && n > 0 && n < limit {
		return n, true
	}
	return limit, false
}

// AbsentPredecessorError reports a predecessor that a signed root's own
// prev_root_id names but that is genuinely absent from the anchor's verified
// store. It is tamper evidence (a deleted root), not an infrastructure failure;
// the scan reports it as a `chain` finding.
type AbsentPredecessorError struct {
	Partition     int
	PredecessorID string
	// NamedBy is the root whose prev_root_id names PredecessorID; empty when
	// the walk started from the anchor-head pointer.
	NamedBy string
}

func (e *AbsentPredecessorError) Error() string {
	return fmt.Sprintf("immudb: enumerate-roots-in-window: predecessor root-id %q does not exist in the anchor's verified store (named by root %q's own prev_root_id; this is genuine absence, not a discovery-index bookkeeping gap)", e.PredecessorID, e.NamedBy)
}

// IndexedRootMissingError reports a discovery-index row that names a root the
// anchor's verified store does not hold. The store is authoritative and the
// index is only a hint, so a root the index lists but the store lacks is a
// deleted root (tamper evidence), not an infrastructure failure; the scan
// reports it as a `chain` finding.
type IndexedRootMissingError struct {
	Partition int
	RootID    string
}

func (e *IndexedRootMissingError) Error() string {
	return fmt.Sprintf("immudb: the discovery index lists root %q in partition %d but the anchor's verified store holds no such root", e.RootID, e.Partition)
}

// ChainInconsistencyError reports that the unauthenticated discovery index and
// the notary-signed prev_root_id chain cannot be reconciled: a root the index
// lists is not on the chain that its listed successor's signed predecessor link
// leads along (for example a root listed under the wrong partition). The index
// is untrusted and the chain is signed, so this is tamper evidence, not an
// infrastructure failure; the scan reports it as a `chain` finding.
type ChainInconsistencyError struct {
	Partition int
	// RootID is the listed root that is not on the signed chain.
	RootID string
	Detail string
}

func (e *ChainInconsistencyError) Error() string {
	return fmt.Sprintf("immudb: enumerate-roots-in-window: partition %d: %s", e.Partition, e.Detail)
}

// immudbRootStream is the lazy form of EnumerateRootsInWindow: it pulls
// discovery-index rows a page at a time, fetches each root from the verified
// KV store, and applies the chain-gap recovery (recoverChainGaps' repair of an
// index that silently dropped a row for a still-anchored root) incrementally,
// so memory is one index page plus the single previous root however large the
// window is -- except while a recovered gap is pending: a backward walk finds
// roots newest-first, so it keeps the gap's root ids (not payloads; see gapRef)
// and the visited set, a few tens of bytes per recovered root, bounded by
// immudbMaxChainWalkSteps.
//
// Gap recovery is only ever triggered by a concrete mismatch -- AnchorHead's
// own root-id missing from the tail, or one root's claimed prev_root_id not
// matching the root listed immediately before it -- never unconditionally, and
// each triggered walk is bounded by immudbMaxChainWalkSteps (the limit applies
// to each walk separately). A walked-to candidate is fetched
// fresh from the verified KV store and yielded as an ordinary EnumeratedRoot;
// it is never accepted purely on the walk's say-so, and still goes through the
// scan's root-signature and anchor-inclusion-proof checks like every other
// root.
//
// If a walk's next hop is genuinely absent from the verified KV store --
// named by a neighbor's own prev_root_id, not merely missing from the index --
// that is real tamper evidence: the stream fails with an
// *AbsentPredecessorError, which the scan converts to a `chain` finding (exit
// 2) rather than a configuration/infrastructure failure (exit 3). Likewise a
// walk that reaches genesis without meeting the root the index lists before
// the walk's start fails with a *ChainInconsistencyError.
type immudbRootStream struct {
	c            *ImmudbClient
	partition    int
	fromTS, toTS int64
	cursor       *indexCursor
	// headAuth is the scan's decision on whether a head is authentic, captured
	// from the context EnumerateRootsInWindow received (see withHeadAuth). Nil
	// when the client is used outside a Scan: tail recovery then fails closed.
	headAuth headAuthFunc

	head     *AnchorPointer
	headSeen bool
	started  bool
	tailDone bool

	// gap holds the roots a chain walk recovered, as ids only and ascending,
	// resolved one at a time as they are yielded (see gapRef). ready holds the
	// root that exposed the gap, yielded after it.
	gap   []gapRef
	ready []EnumeratedRoot
	last  *EnumeratedRoot // the last root yielded: the link the next must chain to

	// steps counts the hops of the walk in progress and visited holds its ids
	// (cyclic prev_root_id detection). Both are per walk: a walk that
	// reconnects clears them, so they never hold more than stepCap entries.
	steps       int
	stepCap     int  // the walk's hop limit (see immudbChainWalkCap)
	capByBudget bool // stepCap was lowered by the memory budget
	visited     map[string]struct{}
	err         error

	// tieTS / tieIDs hold the roots already yielded at the current signed
	// notary_ts_to (O(ties) memory: the set is replaced when the timestamp
	// advances). The index orders equal timestamps by root_id, not by chain, so
	// a walk that recovers a root's predecessor can yield a root whose own
	// index row has not been read yet; that row must then be skipped.
	tieTS  int64
	tieIDs map[string]struct{}
}

// gapRef names one root a chain walk recovered. A backward prev_root_id walk
// finds roots newest-first but the stream yields them oldest-first, so the
// walk cannot stream; what it can do is remember only the ids, which is the
// difference between tens of bytes and a decoded payload (about a kilobyte)
// per root of a gap whose length the untrusted discovery index decides. The
// payload is fetched again, verified, when the root is yielded.
type gapRef struct {
	id      string
	namedBy string // the root whose prev_root_id names id, for error attribution
}

// resolveGap fetches the root a gapRef names. A root the walk just fetched but
// that is gone now was deleted: typed tamper evidence, not a truncation.
func (s *immudbRootStream) resolveGap(ctx context.Context, ref gapRef) (*EnumeratedRoot, error) {
	r, err := s.c.fetchRoot(ctx, ref.id)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, &AbsentPredecessorError{Partition: s.partition, PredecessorID: ref.id, NamedBy: ref.namedBy}
	}
	return r, nil
}

// Next implements RootIterator.
func (s *immudbRootStream) Next(ctx context.Context) (EnumeratedRoot, bool, error) {
	for {
		if len(s.gap) > 0 {
			ref := s.gap[0]
			s.gap[0] = gapRef{}
			s.gap = s.gap[1:]
			r, err := s.resolveGap(ctx, ref)
			if err != nil {
				s.gap, s.ready, s.err = nil, nil, err
				return EnumeratedRoot{}, false, err
			}
			s.emitted(*r)
			return *r, true, nil
		}
		if len(s.ready) > 0 {
			r := s.ready[0]
			s.ready = s.ready[1:]
			s.emitted(r)
			return r, true, nil
		}
		if s.err != nil {
			return EnumeratedRoot{}, false, s.err
		}
		if err := s.fill(ctx); err != nil {
			s.err = err
			return EnumeratedRoot{}, false, err
		}
		if len(s.gap) == 0 && len(s.ready) == 0 && s.tailDone {
			return EnumeratedRoot{}, false, nil
		}
	}
}

// Close implements RootIterator.
func (s *immudbRootStream) Close() error {
	s.gap, s.ready, s.tailDone = nil, nil, true
	return nil
}

func (s *immudbRootStream) emitted(r EnumeratedRoot) {
	cp := r
	s.last = &cp
	if ts := r.Root.GetNotaryTsTo(); ts != 0 {
		if s.tieIDs == nil || ts != s.tieTS {
			s.tieTS, s.tieIDs = ts, map[string]struct{}{}
		}
		s.tieIDs[r.RootID] = struct{}{}
	}
	if s.head != nil && r.RootID == s.head.RootID {
		s.headSeen = true
	}
}

// fill queues the next root(s): the next listed root (preceded by whatever gap
// the chain shows before it) or, once the index is exhausted, the tail gap.
func (s *immudbRootStream) fill(ctx context.Context) error {
	if s.tailDone {
		return nil
	}
	if !s.started {
		s.started = true
		head, err := s.c.AnchorHead(ctx, s.partition)
		var malformed *MalformedHeadError
		switch {
		case errors.As(err, &malformed):
			// The pointer only helps recover roots missing from the tail of the
			// index. An unusable one is reported by the scan as an anchor-head
			// finding; enumeration carries on from the index alone.
			head = nil
		case err != nil:
			return fmt.Errorf("immudb: enumerate-roots-in-window: anchor-head lookup failed: %w", err)
		}
		s.head = head
	}
	for {
		row, ok, err := s.cursor.next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			return s.fillTail(ctx)
		}
		// A root already yielded at this timestamp (recovered as the
		// predecessor of a tied root that sorts earlier by root_id) is not a
		// new root, and must not be walked from or yielded a second time.
		if row.notaryTsTo == s.tieTS && s.tieIDs != nil {
			if _, dup := s.tieIDs[row.rootID]; dup {
				continue
			}
		}
		cur, err := s.c.fetchRoot(ctx, row.rootID)
		if err != nil {
			return err
		}
		if cur == nil {
			return &IndexedRootMissingError{Partition: s.partition, RootID: row.rootID}
		}
		// The index is an untrusted discovery hint and the verified KV entry is
		// the one authoritative object per root-id, so a root-id the index names
		// more than once (e.g. identical data re-anchored under a later
		// notary_ts_to on a retained anchor) is enumerated once. A row whose
		// timestamp differs from the root's own signed one, when the index also
		// lists the root at that signed timestamp inside the window, is the
		// repeat. (Remembering every id seen would cost O(window) memory.)
		if signed := cur.Root.GetNotaryTsTo(); signed != 0 && signed != row.notaryTsTo && signed >= s.fromTS && signed < s.toTS {
			listed, err := s.c.indexListsRoot(ctx, s.partition, signed, row.rootID)
			if err != nil {
				return err
			}
			if listed {
				continue
			}
		}
		prevID := cur.Root.GetPrevRootId()
		switch {
		case s.last == nil:
			// Leading gap: the first listed root has no listed predecessor to
			// compare against, so check its own prev_root_id directly -- the
			// walk stops immediately, cheaply, at the window floor when this is
			// an ordinary boundary rather than a gap.
			if prevID != "" {
				gap, err := s.walk(ctx, prevID, "", cur.RootID)
				if err != nil {
					return err
				}
				s.gap = gap
			}
		case prevID != s.last.RootID && prevID != "":
			// Internal gap. (A root that claims no predecessor yet is listed
			// after others has no link to walk to; that is a chain anomaly for
			// the scan's chain check to report, not an index gap.)
			gap, err := s.walk(ctx, prevID, s.last.RootID, cur.RootID)
			var inc *ChainInconsistencyError
			if errors.As(err, &inc) {
				// cur's own signed chain never reaches the root listed before
				// it: cur is the root that is not on the chain.
				inc.RootID = cur.RootID
			}
			if err != nil {
				return err
			}
			s.gap = gap
		}
		s.ready = append(s.ready, *cur)
		return nil
	}
}

// fillTail recovers a tail gap once the index is exhausted. AnchorHead is the
// authoritative "last root" whenever it falls inside this window (mirrors scan
// step 5's own head-inside-window test): if the stream did not already end
// there, walk backward from the head to recover whatever the index silently
// dropped off the tail.
//
// A head that was already yielded is NOT a gap: it is merely behind the index
// tail. The head pointer may lag the newest roots (for instance, while heartbeat
// roots, tree_size 0, which repeat their predecessor's to_seq, are being
// written), so it can keep naming an older root while newer roots are already indexed.
// Walking back from such a head can never reach the newer tail root and would
// fail a healthy anchor as "irreconcilable".
func (s *immudbRootStream) fillTail(ctx context.Context) error {
	s.tailDone = true
	head := s.head
	// Only an authentic head may start a walk: an unsigned, forged, future-dated
	// or back-dated pointer is reported by the scan as an anchor-head finding
	// instead. Authenticity is the scan's own decision (headAuthDetail: signature
	// under the pinned keys AND the clock checks), handed in through the context,
	// so recovery and the scan cannot disagree about which heads are trusted. With
	// no decision supplied (the client used outside a Scan) no head is trusted, so
	// no walk starts; detection is unaffected, because the tail and trailing-edge
	// checks still report withheld roots.
	if head == nil || s.headAuth == nil || s.headAuth(head) != "" {
		return nil
	}
	if head.NotaryTsTo < s.fromTS || head.NotaryTsTo >= s.toTS || s.headSeen {
		return nil
	}
	if s.last != nil && s.last.RootID == head.RootID {
		return nil
	}
	// The head pointer lives in a mutable object. If the root it names
	// does not exist in the anchor there is nothing to walk back from, and
	// walking would abort the whole scan with a fetch error (exit 3, reserved
	// for configuration and infrastructure failures) for what is tamper
	// evidence. End the stream and let scan step 5's head cross-check report
	// the missing root as an anchor-head finding.
	headRoot, err := s.c.fetchRoot(ctx, head.RootID)
	if err != nil {
		return err
	}
	if headRoot == nil {
		return nil
	}
	reconnect := ""
	if s.last != nil {
		reconnect = s.last.RootID
	}
	gap, err := s.walk(ctx, head.RootID, reconnect, "")
	if err != nil {
		return err
	}
	s.gap = gap
	return nil
}

// walk fetches backward from startRootID via each hop's own prev_root_id until
// it reaches reconnectID (already-known, so trusted without re-fetching), or --
// only when reconnectID is "" -- the window's own floor (notary_ts_to <
// fromTS) or a genesis root (no predecessor). It returns the recovered chain
// ascending by notary_ts_to. A reconnectID never reached before the chain runs
// out (floor or genesis) is an irreconcilable inconsistency between the index
// and the signed chain, not a gap this fallback can safely paper over.
// namedBy is the root whose prev_root_id named startRootID ("" for the
// head pointer), for error attribution.
func (s *immudbRootStream) walk(ctx context.Context, startRootID, reconnectID, namedBy string) ([]gapRef, error) {
	if s.visited == nil {
		s.visited = map[string]struct{}{}
	}
	var gap []gapRef // newest first while walking; reversed on return
	cursor := startRootID
	namedBy0 := namedBy // the root that named startRootID, for error attribution
	for {
		if reconnectID != "" && cursor == reconnectID {
			s.visited, s.steps = nil, 0 // reconnected: release the walk's working set
			return ascending(gap), nil
		}
		if _, dup := s.visited[cursor]; dup {
			return nil, fmt.Errorf("immudb: enumerate-roots-in-window: chain-walk fallback detected a prev_root_id cycle at root-id %q (partition %d window [%d,%d))", cursor, s.partition, s.fromTS, s.toTS)
		}
		s.visited[cursor] = struct{}{}
		s.steps++
		if s.steps > s.stepCap {
			hint := ""
			if s.capByBudget {
				hint = "; the cap is derived from the memory budget: raise --max-memory or lower --concurrency"
			}
			return nil, fmt.Errorf("immudb: enumerate-roots-in-window: chain-walk fallback exceeded its step cap (%d) for partition %d window [%d,%d); the discovery index and the prev_root_id chain have diverged too far to safely reconcile%s",
				s.stepCap, s.partition, s.fromTS, s.toTS, hint)
		}
		candidate, err := s.c.fetchRoot(ctx, cursor)
		if err != nil {
			return nil, err
		}
		if candidate == nil {
			return nil, &AbsentPredecessorError{Partition: s.partition, PredecessorID: cursor, NamedBy: namedBy}
		}
		if ts := candidate.Root.GetNotaryTsTo(); reconnectID == "" && ts != 0 && ts < s.fromTS {
			s.visited, s.steps = nil, 0
			return ascending(gap), nil // legitimate window-floor boundary (see the first-root prev_root_id caveat in roots.go)
		}
		gap = append(gap, gapRef{id: cursor, namedBy: namedBy})
		prevID := candidate.Root.GetPrevRootId()
		if prevID == "" {
			if reconnectID != "" {
				return nil, &ChainInconsistencyError{
					Partition: s.partition, RootID: reconnectID,
					Detail: fmt.Sprintf("root %q is listed just before %q, but %q's signed prev_root_id chain (%q ... genesis root %q) never passes through it -- the discovery index and the signed chain disagree (for example a root listed under the wrong partition, or a tampered index)", reconnectID, namedByOrStart(namedBy0, startRootID), namedByOrStart(namedBy0, startRootID), startRootID, cursor),
				}
			}
			s.visited, s.steps = nil, 0
			return ascending(gap), nil
		}
		namedBy = cursor
		cursor = prevID
	}
}

// ascending reverses a newest-first walk in place (linear time).
func ascending(gap []gapRef) []gapRef {
	for i, j := 0, len(gap)-1; i < j; i, j = i+1, j-1 {
		gap[i], gap[j] = gap[j], gap[i]
	}
	return gap
}

// EnumerateRootsInWindow streams the roots of [fromTS, toTS): the untrusted
// (partition, notary_ts_to, root_id) discovery index supplies candidate
// root-ids, each is fetched via verifiable/get and decoded as a signed envelope, and the
// signed prev_root_id chain repairs the specific case where the index silently
// dropped a row for a root that is still genuinely, durably anchored -- the
// index is never trusted as the sole source of truth. Any other
// corrupted/omitted index row, genuinely absent chain predecessor
// (*AbsentPredecessorError) or listed root the signed chain never passes
// through (*ChainInconsistencyError) is never a silent truncation: it ends the
// stream with that error.
func (c *ImmudbClient) EnumerateRootsInWindow(ctx context.Context, partition int, fromTS, toTS int64) (RootIterator, error) {
	stepCap, byBudget := immudbChainWalkCap(ctx)
	return &immudbRootStream{
		c: c, partition: partition, fromTS: fromTS, toTS: toTS,
		stepCap: stepCap, capByBudget: byBudget,
		headAuth: headAuthFrom(ctx),
		cursor:   c.newIndexCursor(partition, fromTS, toTS),
	}, nil
}

// immudbMaxTrailingWalkSteps bounds the trailing-edge walk on immudb. A hop is
// one verifiable get, so the bound can be generous: it has to cover an honest
// discovery index that lags (heartbeat roots are frequent, and an index outage
// leaves many roots unindexed), because exceeding it is a listing-mismatch
// finding and a lagging index is not tampering. It is far smaller than the
// chain-walk bound (immudbMaxChainWalkSteps), whose hops are cheaper still but
// whose memory is budgeted.
const immudbMaxTrailingWalkSteps = 1000

// MaxTrailingWalkSteps implements AnchorClient.MaxTrailingWalkSteps.
func (c *ImmudbClient) MaxTrailingWalkSteps() int { return immudbMaxTrailingWalkSteps }

// FirstRootAtOrAfter returns the first root the (untrusted) discovery index
// lists with notary_ts_to >= ts, or nil when the index lists none. A root the
// index names but the verified KV store cannot produce is an
// *IndexedRootMissingError. It is a discovery hint for the
// scan's trailing-edge check. The row is unauthenticated, so the caller must
// not trust it: checkTrailingEdge requires the returned root's signed
// partition and notary_ts_to (>= ts) to match, verifies its signature, and
// walks back via prev_root_id from it. An index that names a genuine root far
// past the window (or hides the true first root) lengthens that walk, which
// is capped by immudbMaxTrailingWalkSteps and ends in a listing-mismatch finding.
func (c *ImmudbClient) FirstRootAtOrAfter(ctx context.Context, partition int, ts int64) (*EnumeratedRoot, error) {
	sql := "SELECT notary_ts_to, root_id FROM " + rootsIndexTable +
		" WHERE partition_id = @partition_id AND notary_ts_to >= @ts" +
		" ORDER BY notary_ts_to, root_id LIMIT 1"
	resp, err := c.sqlQuery(ctx, sql, []map[string]interface{}{
		sqlParamStr("partition_id", strconv.Itoa(partition)),
		sqlParamInt("ts", ts),
	})
	if err != nil {
		return nil, fmt.Errorf("immudb: first-root-at-or-after: discovery index query failed: %w", err)
	}
	if len(resp.Rows) == 0 {
		return nil, nil
	}
	// A row that cannot be read is an error, as in the window enumeration:
	// reading it as "nothing after the window" would let a damaged index hide
	// the roots that follow.
	row := resp.Rows[0]
	if len(row.Values) < 2 {
		return nil, fmt.Errorf("immudb: first-root-at-or-after: discovery-index row has %d value(s), want 2", len(row.Values))
	}
	id, ok := row.Values[1].asString()
	if !ok {
		return nil, errors.New("immudb: first-root-at-or-after: discovery-index root_id is not a string")
	}
	root, err := c.fetchRoot(ctx, id)
	if err != nil {
		return nil, err
	}
	if root == nil {
		// Reported like an index row missing its root during enumeration.
		return nil, &IndexedRootMissingError{Partition: partition, RootID: id}
	}
	return root, nil
}
