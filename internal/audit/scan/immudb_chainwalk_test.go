//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFakeImmudbChainWalkServer combines newFakeImmudbSQLServer's discovery-
// index handling and newFakeImmudbKVServer's verifiable/get handling into one
// server, so a single real ImmudbClient can exercise EnumerateRootsInWindow's
// full path -- SQL-derived enumeration plus the recoverChainGaps fallback --
// against a discovery index (indexRows) that may deliberately omit a row
// still present in the verified KV store (kv), or omit it from both.
func newFakeImmudbChainWalkServer(t *testing.T, kv map[string]string, indexRows []windowRow) *httptest.Server {
	t.Helper()
	sorted := make([]windowRow, len(indexRows))
	copy(sorted, indexRows)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].notaryTsTo != sorted[j].notaryTsTo {
			return sorted[i].notaryTsTo < sorted[j].notaryTsTo
		}
		return sorted[i].rootID < sorted[j].rootID
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"token":"tok"}`)
	})
	mux.HandleFunc("/api/db/sqlquery", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Params []struct {
				Name  string                 `json:"name"`
				Value map[string]interface{} `json:"value"`
			} `json:"params"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))

		params := map[string]string{}
		for _, p := range body.Params {
			if s, ok := p.Value["s"].(string); ok {
				params[p.Name] = s
			}
			if n, ok := p.Value["n"].(string); ok {
				params[p.Name] = n
			}
		}
		fromTS, _ := strconv.ParseInt(params["from_ts"], 10, 64)
		toTS, _ := strconv.ParseInt(params["to_ts"], 10, 64)
		afterTS, hasAfter := int64(0), false
		if v, ok := params["after_ts"]; ok {
			hasAfter = true
			afterTS, _ = strconv.ParseInt(v, 10, 64)
		}
		afterRoot := params["after_root_id"]

		var matched []windowRow
		for _, row := range sorted {
			if row.notaryTsTo < fromTS || row.notaryTsTo >= toTS {
				continue
			}
			if hasAfter && row.notaryTsTo <= afterTS && (row.notaryTsTo != afterTS || row.rootID <= afterRoot) {
				continue
			}
			matched = append(matched, row)
		}
		if len(matched) > rootsWindowPageSize {
			matched = matched[:rootsWindowPageSize]
		}

		type sqlRow struct {
			Values []sqlValue `json:"values"`
		}
		resp := struct {
			Rows []sqlRow `json:"rows"`
		}{}
		for _, row := range matched {
			ts := strconv.FormatInt(row.notaryTsTo, 10)
			rootID := row.rootID
			resp.Rows = append(resp.Rows, sqlRow{Values: []sqlValue{{N: &ts}, {S: &rootID}}})
		}
		require.NoError(t, json.NewEncoder(w).Encode(resp))
	})
	mux.HandleFunc("/api/db/verifiable/get", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			KeyRequest struct {
				Key string `json:"key"`
			} `json:"keyRequest"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		keyBytes, err := base64.StdEncoding.DecodeString(body.KeyRequest.Key)
		require.NoError(t, err)
		value, ok := kv[string(keyBytes)]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"error":"key not found"}`)
			return
		}
		resp := map[string]interface{}{
			"entry": map[string]interface{}{
				"value": base64.StdEncoding.EncodeToString([]byte(value)),
			},
		}
		require.NoError(t, json.NewEncoder(w).Encode(resp))
	})
	return httptest.NewServer(mux)
}

// rootJSON serializes a signed root fixture (e.g. from buildSignedRoot) the same
// way the notary write path stores it as an immudb KV value: the verbatim signed
// envelope. (The name is historical.)
func rootJSON(t *testing.T, root rootFixture) string {
	t.Helper()
	return string(rootAs(rootID(t, root), root).Envelope)
}

func rootID(t *testing.T, root rootFixture) string {
	t.Helper()
	require.NotEmpty(t, root.root.RootHash)
	return "root-" + string(root.root.RootHash)
}

// latestPtrJSON is the anchored signed head (partition 0) naming rid, signed by
// kp the way the notary signs it (head_ts = the tip's notary_ts_to).
func latestPtrJSON(t *testing.T, kp testKeyPair, rid string, toSeq, notaryTsTo int64) string {
	t.Helper()
	return string(kp.signedHead(0, AnchorPointer{RootID: rid, ToSeq: toSeq, NotaryTsTo: notaryTsTo}).Envelope)
}

// TestImmudbEnumerateRootsInWindowRecoversInternalIndexGap is regression (a)
// for a missing index row: a notary_root_index row for an otherwise durably-anchored
// root (B, in the middle of the chain) goes missing while B's own verified
// KV entry is untouched. EnumerateRootsInWindow must recover B via the
// prev_root_id chain-walk fallback and return the full, correctly-ordered
// A->B->C chain -- exactly what scan.go's step-2b chain check needs to avoid
// raising a false "chain" finding for a gap that was never real tampering.
func TestImmudbEnumerateRootsInWindowRecoversInternalIndexGap(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	rootC := buildSignedRoot(t, kp, []byte("hash-c"), 0, 1, 1, 2, 2, 300, idB, []byte("hash-b"))
	idC := rootID(t, rootC)

	kv := map[string]string{
		idA: rootJSON(t, rootA),
		idB: rootJSON(t, rootB),
		idC: rootJSON(t, rootC),
	}
	// B's discovery-index row is silently missing -- only A and C are named.
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA},
		{notaryTsTo: 300, rootID: idC},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err)

	require.Len(t, got, 3)
	assert.Equal(t, []string{idA, idB, idC}, []string{got[0].RootID, got[1].RootID, got[2].RootID})
	// The recovered root's own linkage is intact -- exactly the condition
	// scan.go step 2b's chain check requires to report no finding.
	curPrevID := got[1].Root.GetPrevRootId()
	assert.Equal(t, idA, curPrevID)
	curPrevID = got[2].Root.GetPrevRootId()
	assert.Equal(t, idB, curPrevID)
}

// TestImmudbEnumerateRootsInWindowTailGapRecoveredViaAnchorHead exercises the
// AnchorHead-anchored trigger specifically (as opposed to the internal
// pairwise trigger above): the *last* root's own discovery-index row is
// missing, so only comparing the SQL-derived tail against AnchorHead can
// notice the gap -- realizing the original (now-corrected) comment's literal
// claim of "walking backward from AnchorHead."
func TestImmudbEnumerateRootsInWindowTailGapRecoveredViaAnchorHead(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)

	kv := map[string]string{
		idA:             rootJSON(t, rootA),
		idB:             rootJSON(t, rootB),
		latestPtrKey(0): latestPtrJSON(t, kp, idB, 1, 200),
	}
	// B (the tail/head) is missing from the discovery index entirely.
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err)

	require.Len(t, got, 2)
	assert.Equal(t, []string{idA, idB}, []string{got[0].RootID, got[1].RootID})
}

// TestImmudbEnumerateRootsInWindowGenuineAbsenceIsTypedError is regression (b)
// for a missing index row: both B's discovery-index row AND its verified KV entry are
// gone (as opposed to (a), where only the index row went missing). The
// chain-walk fallback must not treat this as "recovered, move on" -- A and C
// still name B as their link, so the walk reaches B's root-id and gets a
// genuine not-found from the verified store, which must still fail closed with
// an *AbsentPredecessorError, which the scan reports as a chain finding.
func TestImmudbEnumerateRootsInWindowGenuineAbsenceIsTypedError(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	rootC := buildSignedRoot(t, kp, []byte("hash-c"), 0, 1, 1, 2, 2, 300, idB, []byte("hash-b"))
	idC := rootID(t, rootC)

	kv := map[string]string{
		idA: rootJSON(t, rootA),
		// idB deliberately absent from the verified KV store too.
		idC: rootJSON(t, rootC),
	}
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA},
		{notaryTsTo: 300, rootID: idC},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	_, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.Error(t, err, "genuine absence of a chain predecessor must fail closed, not be silently recovered as if it were only an index gap")
	var absent *AbsentPredecessorError
	require.ErrorAs(t, err, &absent, "must be a typed error so the scan reports a chain finding, not exit 3")
	assert.Equal(t, idB, absent.PredecessorID)
	assert.Equal(t, idC, absent.NamedBy)
	assert.Contains(t, err.Error(), "does not exist in the anchor's verified store")
}

// TestImmudbEnumerateRootsInWindowFirstRootBoundaryIsNotAnError confirms the
// leading-gap check's cheap boundary case still behaves like scan.go's own
// documented caveat (scan.go:116-120): the first enumerated root's own
// prev_root_id may legitimately point outside the window (its predecessor's
// notary_ts_to < fromTS) -- that must never be misread as a recoverable gap
// or, worse, a hard error.
func TestImmudbEnumerateRootsInWindowFirstRootBoundaryIsNotAnError(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 50, "", nil)
	idA := rootID(t, rootA)
	// rootB's predecessor is A, but A's notary_ts_to (50) sits below this
	// scan's fromTS (100) -- a genuinely out-of-window predecessor, not a
	// dropped index row.
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)

	kv := map[string]string{
		idA: rootJSON(t, rootA),
		idB: rootJSON(t, rootB),
	}
	indexRows := []windowRow{
		{notaryTsTo: 200, rootID: idB},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 100, 1000)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, idB, got[0].RootID)
}

// TestImmudbEnumerateRootsInWindowChainWalkBoundedThrows mirrors
// TestImmudbRootsInWindowExceedsCapReturnsError's throw-never-silently-
// truncate convention for the chain-walk fallback specifically: a gap deeper
// than immudbMaxChainWalkSteps must throw, never silently give up partway
// and return an incomplete-but-unflagged result.
func TestImmudbEnumerateRootsInWindowChainWalkBoundedThrows(t *testing.T) {
	origCap := immudbMaxChainWalkSteps
	immudbMaxChainWalkSteps = 1
	defer func() { immudbMaxChainWalkSteps = origCap }()

	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	rootC := buildSignedRoot(t, kp, []byte("hash-c"), 0, 1, 1, 2, 2, 300, idB, []byte("hash-b"))
	idC := rootID(t, rootC)

	kv := map[string]string{
		idA: rootJSON(t, rootA),
		idB: rootJSON(t, rootB),
		idC: rootJSON(t, rootC),
	}
	// Both A and B's discovery-index rows are missing -- a 2-hop gap, deeper
	// than the (lowered) 1-step cap.
	indexRows := []windowRow{
		{notaryTsTo: 300, rootID: idC},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	_, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeded its step cap")
}

// TestImmudbEnumerateRootsInWindowHeadBehindIndexTailIsNotAnError: anchors
// written before the service advanced the latest-root pointer through
// heartbeat roots (tree_size 0, which repeat their predecessor's to_seq) keep
// naming the last data root (B) while a newer heartbeat root (C) is already
// indexed. The head is in the enumerated list, merely behind its tail, so
// enumeration must succeed with all three roots instead of walking back from
// B and hard-failing as "irreconcilable".
func TestImmudbEnumerateRootsInWindowHeadBehindIndexTailIsNotAnError(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	heartbeat := buildSignedRoot(t, kp, []byte("hash-c"), 0, 1, 0, 1, 1, 300, idB, []byte("hash-b"))
	idC := rootID(t, heartbeat)

	kv := map[string]string{
		idA:             rootJSON(t, rootA),
		idB:             rootJSON(t, rootB),
		idC:             rootJSON(t, heartbeat),
		latestPtrKey(0): latestPtrJSON(t, kp, idB, 1, 200), // stale: names B, not the heartbeat C
	}
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA},
		{notaryTsTo: 200, rootID: idB},
		{notaryTsTo: 300, rootID: idC},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, []string{idA, idB, idC}, []string{got[0].RootID, got[1].RootID, got[2].RootID})
}

// TestImmudbEnumerateRootsInWindowDuplicateIndexRowsAreDeduplicated pins the
// "fetch of root \"\"" abort seen live: the same root-id was indexed twice
// under different notary_ts_to values (identical data re-anchored on a
// retained anchor), so the genesis root appeared again after its own
// successor. Its prev_root_id is empty, which the internal-gap check took for
// a broken link and tried to walk to the empty id. The discovery index is an
// untrusted hint and the verified KV entry is the one authoritative object, so
// a repeated root-id is enumerated once.
func TestImmudbEnumerateRootsInWindowDuplicateIndexRowsAreDeduplicated(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)

	kv := map[string]string{
		idA: rootJSON(t, rootA),
		idB: rootJSON(t, rootB),
	}
	// A is indexed twice: at its real timestamp and again, later, as if it had
	// been re-anchored after a notary reset.
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA},
		{notaryTsTo: 200, rootID: idB},
		{notaryTsTo: 500, rootID: idA},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err, "a repeated index row must not abort the scan")
	require.Len(t, got, 2)
	assert.Equal(t, []string{idA, idB}, []string{got[0].RootID, got[1].RootID})
}

// TestImmudbEnumerateRootsInWindowGenesisAfterOthersIsNotAFetchError covers the
// distinct-roots variant: a genuine second genesis root (empty prev_root_id)
// listed after other roots. That is a chain anomaly for the scan's step 2b to
// report as a `chain` finding; enumeration must return the roots rather than
// attempt to walk to an empty predecessor id and abort.
func TestImmudbEnumerateRootsInWindowGenesisAfterOthersIsNotAFetchError(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	rootG := buildSignedRoot(t, kp, []byte("hash-g"), 0, 1, 1, 2, 2, 300, "", nil)
	idG := rootID(t, rootG)

	kv := map[string]string{
		idA: rootJSON(t, rootA),
		idB: rootJSON(t, rootB),
		idG: rootJSON(t, rootG),
	}
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA},
		{notaryTsTo: 200, rootID: idB},
		{notaryTsTo: 300, rootID: idG},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err)
	require.Len(t, got, 3)
	assert.Equal(t, []string{idA, idB, idG}, []string{got[0].RootID, got[1].RootID, got[2].RootID})
}

// TestImmudbEnumerateRootsInWindowHeadNamingMissingRootIsNotAHardError pins the
// forged-pointer case: the latest-root pointer is an unsigned, mutable object, and
// here it names a root that does not exist in the anchor. Walking back from it
// aborted the whole scan with a "does not exist" fetch error (exit 3, reserved for
// configuration and infrastructure failures) for what is tamper evidence.
// Enumeration must return the roots the index names and leave the pointer to scan
// step 5's head cross-check, which reports it as an anchor-head finding (exit 2).
func TestImmudbEnumerateRootsInWindowHeadNamingMissingRootIsNotAHardError(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)

	kv := map[string]string{
		idA:             rootJSON(t, rootA),
		idB:             rootJSON(t, rootB),
		latestPtrKey(0): latestPtrJSON(t, kp, "root-that-does-not-exist-in-the-anchor", 9, 250),
	}
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA},
		{notaryTsTo: 200, rootID: idB},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err, "a forged head must not abort enumeration with a fetch error")
	require.Len(t, got, 2)
	assert.Equal(t, []string{idA, idB}, []string{got[0].RootID, got[1].RootID})
}

// TestImmudbEnumerateRootsInWindowForeignRootIsTypedChainInconsistency covers a
// root from another partition's chain listed in this partition's discovery
// index. The heartbeat H after it names B as its predecessor, so the signed
// chain behind H never passes through the foreign root X; walking back from B
// reaches genesis without meeting X. That must be a typed error (the scan
// reports a chain finding naming X), not a bare error that exits 3.
func TestImmudbEnumerateRootsInWindowForeignRootIsTypedChainInconsistency(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 2, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 2, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	// X belongs to partition 1's chain (its own genesis F), yet is listed here.
	rootF := buildSignedRoot(t, kp, []byte("hash-f"), 1, 2, 1, 0, 0, 150, "", nil)
	idF := rootID(t, rootF)
	rootX := buildSignedRoot(t, kp, []byte("hash-x"), 1, 2, 1, 1, 1, 250, idF, []byte("hash-f"))
	idX := rootID(t, rootX)
	rootH := buildSignedRoot(t, kp, []byte("hash-h"), 0, 2, 0, 1, 1, 300, idB, []byte("hash-b"))
	idH := rootID(t, rootH)

	kv := map[string]string{
		idA: rootJSON(t, rootA), idB: rootJSON(t, rootB), idF: rootJSON(t, rootF),
		idX: rootJSON(t, rootX), idH: rootJSON(t, rootH),
	}
	indexRows := []windowRow{
		{notaryTsTo: 100, rootID: idA}, {notaryTsTo: 200, rootID: idB},
		{notaryTsTo: 250, rootID: idX}, {notaryTsTo: 300, rootID: idH},
	}
	srv := newFakeImmudbChainWalkServer(t, kv, indexRows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	_, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	var inc *ChainInconsistencyError
	require.ErrorAs(t, err, &inc, "an index that disagrees with the signed chain is tamper evidence, a typed error the scan can report")
	assert.Equal(t, idX, inc.RootID, "the finding must name the root that is not on the signed chain")
	assert.Equal(t, 0, inc.Partition)
	assert.Contains(t, inc.Detail, "never passes through it")
}

// A malformed head pointer must not abort enumeration: the pointer only helps
// recover roots missing from the tail of the index, and the scan reports an
// unusable one as an anchor-head finding. The roots the index lists are still
// returned.
func TestImmudbEnumerateRootsInWindowToleratesMalformedHeadPointer(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	kv := map[string]string{
		idA:             rootJSON(t, rootA),
		idB:             rootJSON(t, rootB),
		latestPtrKey(0): `{"root-id":"` + idB + `","to-seq":1}`, // no notary-ts-to
	}
	srv := newFakeImmudbChainWalkServer(t, kv, []windowRow{{notaryTsTo: 100, rootID: idA}, {notaryTsTo: 200, rootID: idB}})
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, []string{idA, idB}, []string{got[0].RootID, got[1].RootID})
}

// Two roots can share a notary_ts_to, and the discovery index orders ties by
// root_id, not by chain. When the later root in the chain sorts first, the
// walk that recovers its predecessor must not make that predecessor's own
// index row look like a second, unrelated root.
func TestImmudbEnumerateRootsInWindowEqualTimestampsOutOfChainOrder(t *testing.T) {
	kp := genTestKeyPair(t)

	t.Run("genesis predecessor is yielded once", func(t *testing.T) {
		// "root-hash-a" < "root-hash-z": the index lists B (chain-later) first.
		rootA := buildSignedRoot(t, kp, []byte("hash-z"), 0, 1, 1, 0, 0, 100, "", nil)
		idA := rootID(t, rootA)
		rootB := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 1, 1, 100, idA, []byte("hash-z"))
		idB := rootID(t, rootB)
		require.Less(t, idB, idA)

		srv := newFakeImmudbChainWalkServer(t,
			map[string]string{idA: rootJSON(t, rootA), idB: rootJSON(t, rootB)},
			[]windowRow{{notaryTsTo: 100, rootID: idA}, {notaryTsTo: 100, rootID: idB}})
		defer srv.Close()

		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err)
		require.Len(t, got, 2, "each root exactly once")
		assert.Equal(t, []string{idA, idB}, []string{got[0].RootID, got[1].RootID}, "chain order, not index order")
	})

	t.Run("predecessor outside the tie is not a cycle", func(t *testing.T) {
		rootY := buildSignedRoot(t, kp, []byte("hash-y"), 0, 1, 1, 0, 0, 50, "", nil)
		idY := rootID(t, rootY)
		rootA := buildSignedRoot(t, kp, []byte("hash-z"), 0, 1, 1, 1, 1, 100, idY, []byte("hash-y"))
		idA := rootID(t, rootA)
		rootB := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 2, 2, 100, idA, []byte("hash-z"))
		idB := rootID(t, rootB)

		srv := newFakeImmudbChainWalkServer(t,
			map[string]string{idY: rootJSON(t, rootY), idA: rootJSON(t, rootA), idB: rootJSON(t, rootB)},
			[]windowRow{{notaryTsTo: 50, rootID: idY}, {notaryTsTo: 100, rootID: idA}, {notaryTsTo: 100, rootID: idB}})
		defer srv.Close()

		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err, "a healthy anchor must not abort or raise a chain inconsistency")
		require.Len(t, got, 3)
		assert.Equal(t, []string{idY, idA, idB}, []string{got[0].RootID, got[1].RootID, got[2].RootID})
	})

	t.Run("window floor between the tie and its predecessor", func(t *testing.T) {
		// Y is before the window; the tie is the window's first roots.
		rootY := buildSignedRoot(t, kp, []byte("hash-y"), 0, 1, 1, 0, 0, 50, "", nil)
		idY := rootID(t, rootY)
		rootA := buildSignedRoot(t, kp, []byte("hash-z"), 0, 1, 1, 1, 1, 100, idY, []byte("hash-y"))
		idA := rootID(t, rootA)
		rootB := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 2, 2, 100, idA, []byte("hash-z"))
		idB := rootID(t, rootB)

		srv := newFakeImmudbChainWalkServer(t,
			map[string]string{idY: rootJSON(t, rootY), idA: rootJSON(t, rootA), idB: rootJSON(t, rootB)},
			[]windowRow{{notaryTsTo: 50, rootID: idY}, {notaryTsTo: 100, rootID: idA}, {notaryTsTo: 100, rootID: idB}})
		defer srv.Close()

		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 75, 1000)
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, []string{idA, idB}, []string{got[0].RootID, got[1].RootID})
	})

	t.Run("three-way tie listed in reverse chain order", func(t *testing.T) {
		rootA := buildSignedRoot(t, kp, []byte("hash-z"), 0, 1, 1, 0, 0, 100, "", nil)
		idA := rootID(t, rootA)
		rootB := buildSignedRoot(t, kp, []byte("hash-m"), 0, 1, 1, 1, 1, 100, idA, []byte("hash-z"))
		idB := rootID(t, rootB)
		rootC := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 2, 2, 100, idB, []byte("hash-m"))
		idC := rootID(t, rootC)

		srv := newFakeImmudbChainWalkServer(t,
			map[string]string{idA: rootJSON(t, rootA), idB: rootJSON(t, rootB), idC: rootJSON(t, rootC)},
			[]windowRow{{notaryTsTo: 100, rootID: idA}, {notaryTsTo: 100, rootID: idB}, {notaryTsTo: 100, rootID: idC}})
		defer srv.Close()

		got, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
		require.NoError(t, err)
		require.Len(t, got, 3)
		assert.Equal(t, []string{idA, idB, idC}, []string{got[0].RootID, got[1].RootID, got[2].RootID})
	})
}

// getKeyHook wraps the transport of a fake immudb server: it sees every
// verifiable/get by key and may answer one itself (as the server would for an
// absent key), so a test can make a root disappear between two fetches.
type getKeyHook struct {
	next http.RoundTripper
	// onGet is called with the key and the 1-based count of gets for it; a
	// true result answers that request with 400 "key not found".
	onGet func(key string, n int) (notFound bool)
	count map[string]int
}

func (h *getKeyHook) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/api/db/verifiable/get" && h.onGet != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
		var parsed struct {
			KeyRequest struct {
				Key string `json:"key"`
			} `json:"keyRequest"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return nil, err
		}
		raw, err := base64.StdEncoding.DecodeString(parsed.KeyRequest.Key)
		if err != nil {
			return nil, err
		}
		if h.count == nil {
			h.count = map[string]int{}
		}
		h.count[string(raw)]++
		if h.onGet(string(raw), h.count[string(raw)]) {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Status:     "400 Bad Request",
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":"key not found"}`)),
				Request:    req,
			}, nil
		}
	}
	return h.next.RoundTrip(req)
}

// chainOf builds n chained roots (ids ascending by chain and by timestamp)
// and a KV store holding them plus a head pointer at the last one. The
// discovery index is left empty, so the whole chain is a tail gap.
func chainOf(t *testing.T, kp testKeyPair, n int) (ids []string, kv map[string]string) {
	t.Helper()
	kv = map[string]string{}
	var prevID string
	var prevHash []byte
	for i := 0; i < n; i++ {
		hash := []byte(fmt.Sprintf("h-%d", i))
		r := buildSignedRoot(t, kp, hash, 0, 1, 1, int64(i), int64(i), int64(100+i), prevID, prevHash)
		id := rootID(t, r)
		kv[id] = rootJSON(t, r)
		ids = append(ids, id)
		prevID, prevHash = id, hash
	}
	kv[latestPtrKey(0)] = latestPtrJSON(t, kp, ids[n-1], int64(n-1), int64(100+n-1))
	return ids, kv
}

// A recovered gap is held as root ids, not decoded payloads: a long gap (the
// untrusted index decides its length) must not hold every payload at once.
func TestImmudbWalkGapHoldsIDsNotPayloads(t *testing.T) {
	kp := genTestKeyPair(t)
	const n = 400
	ids, kv := chainOf(t, kp, n)
	srv := newFakeImmudbChainWalkServer(t, kv, nil)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	it, err := client.EnumerateRootsInWindow(headAuthCtx(kp), 0, 0, 10_000)
	require.NoError(t, err)
	s := it.(*immudbRootStream)

	first, ok, err := s.Next(context.Background())
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, ids[0], first.RootID)
	assert.Empty(t, s.ready, "no decoded payloads are queued behind the first root")
	assert.Len(t, s.gap, n-1, "the rest of the gap is queued as ids")

	got := []string{first.RootID}
	for {
		r, ok, err := s.Next(context.Background())
		require.NoError(t, err)
		if !ok {
			break
		}
		got = append(got, r.RootID)
	}
	assert.Equal(t, ids, got, "the whole gap is yielded once, in chain order")
}

// A root that is fetched while walking back but gone when it is yielded is a
// deleted root: typed tamper evidence, never a silent truncation.
func TestImmudbWalkGapRootVanishingBeforeYieldIsAbsentPredecessor(t *testing.T) {
	kp := genTestKeyPair(t)
	ids, kv := chainOf(t, kp, 6)
	srv := newFakeImmudbChainWalkServer(t, kv, nil)
	defer srv.Close()

	target := ids[2]
	hook := &getKeyHook{next: http.DefaultTransport}
	// Fetch 1 is the walk back from the head; fetch 2 is the one made when the
	// root is yielded. Make the root vanish in between.
	hook.onGet = func(key string, n int) bool { return key == target && n >= 2 }
	client := &ImmudbClient{BaseURL: srv.URL, HTTPClient: &http.Client{Transport: hook}}

	_, err := enumerateAll(client, headAuthCtx(kp), 0, 0, 10_000)
	var absent *AbsentPredecessorError
	require.ErrorAs(t, err, &absent)
	assert.Equal(t, target, absent.PredecessorID)
	assert.Equal(t, ids[3], absent.NamedBy, "named by the root that follows it in the chain")
}

func TestChainWalkStepsDerivedFromMemoryBudget(t *testing.T) {
	// 100 bytes per step, the budget shared by the concurrent partitions.
	assert.Equal(t, 1_000, chainWalkStepsFor(1_000*chainWalkStepBytes*4, 4))
	assert.Equal(t, immudbMaxChainWalkSteps, chainWalkStepsFor(DefaultMaxMemoryBytes, 1), "the constant is the upper bound")
	assert.Equal(t, immudbMaxChainWalkSteps, chainWalkStepsFor(0, 0), "unset budget and concurrency use the defaults")
	assert.Equal(t, 1, chainWalkStepsFor(10, 8), "never below one step")

	ctx := context.Background()
	n, byBudget := immudbChainWalkCap(ctx)
	assert.Equal(t, immudbMaxChainWalkSteps, n)
	assert.False(t, byBudget)
	n, byBudget = immudbChainWalkCap(withChainWalkCap(ctx, 7))
	assert.Equal(t, 7, n)
	assert.True(t, byBudget)
	n, byBudget = immudbChainWalkCap(withChainWalkCap(ctx, 0))
	assert.Equal(t, immudbMaxChainWalkSteps, n, "an unplanned (zero) cap means the ceiling")
	assert.False(t, byBudget)
	n, byBudget = immudbChainWalkCap(withChainWalkCap(ctx, immudbMaxChainWalkSteps*2))
	assert.Equal(t, immudbMaxChainWalkSteps, n)
	assert.False(t, byBudget, "a cap above the ceiling is the ceiling")
}

// A walk longer than the budget affords is an error that names the knob, never
// a finding and never a silent truncation.
func TestImmudbChainWalkExceedingMemoryBudgetNamesTheKnob(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	rootC := buildSignedRoot(t, kp, []byte("hash-c"), 0, 1, 1, 2, 2, 300, idB, []byte("hash-b"))
	idC := rootID(t, rootC)
	kv := map[string]string{idA: rootJSON(t, rootA), idB: rootJSON(t, rootB), idC: rootJSON(t, rootC)}
	srv := newFakeImmudbChainWalkServer(t, kv, []windowRow{{notaryTsTo: 300, rootID: idC}}) // a 2-hop gap
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	_, err := enumerateAll(client, withChainWalkCap(headAuthCtx(kp), 1), 0, 0, 1000)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "step cap (1)")
	assert.Contains(t, err.Error(), "--max-memory")
	var absent *AbsentPredecessorError
	var inconsistent *ChainInconsistencyError
	assert.False(t, errors.As(err, &absent) || errors.As(err, &inconsistent), "an error, not a finding")

	// Enough budget for the same gap recovers it.
	got, err := enumerateAll(client, withChainWalkCap(headAuthCtx(kp), 2), 0, 0, 1000)
	require.NoError(t, err)
	require.Len(t, got, 3)
}

// A walk that reconnects releases its visited set, so it is not held for the
// rest of the partition.
func TestImmudbChainWalkClearsVisitedAfterReconnect(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	rootB := buildSignedRoot(t, kp, []byte("hash-b"), 0, 1, 1, 1, 1, 200, idA, []byte("hash-a"))
	idB := rootID(t, rootB)
	rootC := buildSignedRoot(t, kp, []byte("hash-c"), 0, 1, 1, 2, 2, 300, idB, []byte("hash-b"))
	idC := rootID(t, rootC)
	kv := map[string]string{idA: rootJSON(t, rootA), idB: rootJSON(t, rootB), idC: rootJSON(t, rootC)}
	// B's index row is missing: the walk from C recovers it and reconnects at A.
	srv := newFakeImmudbChainWalkServer(t, kv, []windowRow{{notaryTsTo: 100, rootID: idA}, {notaryTsTo: 300, rootID: idC}})
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	it, err := client.EnumerateRootsInWindow(headAuthCtx(kp), 0, 0, 1000)
	require.NoError(t, err)
	got, err := CollectRoots(context.Background(), it)
	require.NoError(t, err)
	require.Len(t, got, 3)
	s, ok := it.(*immudbRootStream)
	require.True(t, ok)
	assert.Empty(t, s.visited)
	assert.Zero(t, s.steps)
}

// An index row that names a root the store does not hold is corruption, not
// "no root after the window": reading it as the latter would let a tampered
// index hide the roots that follow.
func TestImmudbFirstRootAtOrAfterIndexNamingMissingRootIsAnError(t *testing.T) {
	serve := func(rows ...windowRow) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, `{"token":"tok"}`) })
		mux.HandleFunc("/api/db/sqlquery", func(w http.ResponseWriter, _ *http.Request) {
			type sqlRow struct {
				Values []sqlValue `json:"values"`
			}
			resp := struct {
				Rows []sqlRow `json:"rows"`
			}{}
			for _, r := range rows {
				ts, id := strconv.FormatInt(r.notaryTsTo, 10), r.rootID
				resp.Rows = append(resp.Rows, sqlRow{Values: []sqlValue{{N: &ts}, {S: &id}}})
			}
			require.NoError(t, json.NewEncoder(w).Encode(resp))
		})
		mux.HandleFunc("/api/db/verifiable/get", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"error":"key not found"}`)
		})
		return httptest.NewServer(mux)
	}

	srv := serve(windowRow{notaryTsTo: 2000, rootID: "ghost"})
	defer srv.Close()
	root, err := (&ImmudbClient{BaseURL: srv.URL}).FirstRootAtOrAfter(context.Background(), 0, 1000)
	require.Error(t, err)
	assert.Nil(t, root)
	var missing *IndexedRootMissingError
	require.ErrorAs(t, err, &missing, "a deleted root is a finding, not an infrastructure error")
	assert.Equal(t, "ghost", missing.RootID)

	// With nothing in the index there is simply no root after the window.
	empty := serve()
	defer empty.Close()
	root, err = (&ImmudbClient{BaseURL: empty.URL}).FirstRootAtOrAfter(context.Background(), 0, 1000)
	require.NoError(t, err)
	assert.Nil(t, root)
}

// An index row whose root is gone from the verified store is a deleted root:
// a typed error the scan reports as a chain finding, not an exit-3 abort.
func TestImmudbEnumerateRootsInWindowIndexedRootMissingIsTypedError(t *testing.T) {
	kp := genTestKeyPair(t)
	rootA := buildSignedRoot(t, kp, []byte("hash-a"), 0, 1, 1, 0, 0, 100, "", nil)
	idA := rootID(t, rootA)
	kv := map[string]string{idA: rootJSON(t, rootA)}
	srv := newFakeImmudbChainWalkServer(t, kv, []windowRow{
		{notaryTsTo: 100, rootID: idA},
		{notaryTsTo: 200, rootID: "deleted-root"},
	})
	defer srv.Close()

	_, err := enumerateAll(&ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp), 0, 0, 1000)
	var missing *IndexedRootMissingError
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, "deleted-root", missing.RootID)
	assert.Equal(t, 0, missing.Partition)

	ps := &partitionScan{col: newFindingCollector(nil, 0)}
	require.True(t, recordEnumerationFinding(ps, 0, err))
	assert.True(t, ps.enumerationFailed)
	assert.Equal(t, 1, ps.col.byKind[string(KindChain)])
}

// A discovery-index row that cannot be read is an error, not "no root after the
// window": a damaged index must not be able to hide the roots that follow.
func TestImmudbFirstRootAtOrAfterMalformedRowIsAnError(t *testing.T) {
	ts := "2000"
	for name, values := range map[string][]sqlValue{
		"too few values":          {{N: &ts}},
		"root_id is not a string": {{N: &ts}, {N: &ts}},
	} {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, `{"token":"tok"}`) })
			mux.HandleFunc("/api/db/sqlquery", func(w http.ResponseWriter, _ *http.Request) {
				type sqlRow struct {
					Values []sqlValue `json:"values"`
				}
				require.NoError(t, json.NewEncoder(w).Encode(struct {
					Rows []sqlRow `json:"rows"`
				}{Rows: []sqlRow{{Values: values}}}))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()
			root, err := (&ImmudbClient{BaseURL: srv.URL}).FirstRootAtOrAfter(context.Background(), 0, 1000)
			require.Error(t, err)
			assert.Nil(t, root)
			assert.Contains(t, err.Error(), "first-root-at-or-after")
		})
	}
}
