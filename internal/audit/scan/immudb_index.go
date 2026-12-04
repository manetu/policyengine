//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
)

// This file is part of the immudb anchor client: the untrusted SQL discovery
// index and the paged, keyset-ordered reads over it.

// --- SQL discovery index ---

type sqlValue struct {
	S *string `json:"s"`
	// N is immudb's protojson oneof shape for an int64 SQL column value,
	// arriving JSON-encoded as a string -- mirroring sqlParamInt's own
	// request-side encoding.
	N *string `json:"n"`
}

func (v sqlValue) asString() (string, bool) {
	if v.S == nil {
		return "", false
	}
	return *v.S, true
}

func (v sqlValue) asInt64() (int64, bool) {
	if v.N == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(*v.N, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

type sqlQueryResponse struct {
	Rows []struct {
		Values []sqlValue `json:"values"`
	} `json:"rows"`
}

func (c *ImmudbClient) sqlQuery(ctx context.Context, sql string, params []map[string]interface{}) (*sqlQueryResponse, error) {
	body := map[string]interface{}{"sql": sql}
	if len(params) > 0 {
		body["params"] = params
	}
	reqBody, _ := json.Marshal(body)
	resp, err := c.callWithRefresh(ctx, joinURL(c.BaseURL, "/api/db/sqlquery"), reqBody)
	if err != nil {
		return nil, err
	}
	if resp.status != 200 {
		return nil, fmt.Errorf("immudb: sqlquery failed: status %d: %s", resp.status, safeBody(resp.body))
	}
	var out sqlQueryResponse
	if err := json.Unmarshal(resp.body, &out); err != nil {
		return nil, fmt.Errorf("immudb: sqlquery response decode failed: %w", err)
	}
	return &out, nil
}

func sqlParamStr(name, value string) map[string]interface{} {
	return map[string]interface{}{"name": name, "value": map[string]interface{}{"s": value}}
}

func sqlParamInt(name string, value int64) map[string]interface{} {
	return map[string]interface{}{"name": name, "value": map[string]interface{}{"n": strconv.FormatInt(value, 10)}}
}

// rootsWindowPageSize bounds how many discovery-index rows one
// queryRootsIndexPage call requests. It is a var, not a const, solely so tests
// can lower it to exercise multi-page pagination without a thousand-row
// fixture.
var rootsWindowPageSize = 1000

// windowRow is one (notary_ts_to, root_id) row from the discovery index --
// the composite keyset cursor queryRootsIndexPage's pagination advances by.
type windowRow struct {
	notaryTsTo int64
	rootID     string
}

// queryRootsIndexPage fetches one page (at most limit rows) of the
// discovery index for partition's roots whose notary_ts_to falls in
// [fromTS, toTS), ordered ascending by (notary_ts_to, root_id), so a
// notary_ts_to tie never causes a skipped or duplicated row across pages.
// after, when non-nil, is the previous page's last row; only rows strictly
// greater than that composite key are returned.
func (c *ImmudbClient) queryRootsIndexPage(ctx context.Context, partition int, fromTS, toTS int64, after *windowRow, limit int) ([]windowRow, int, error) {
	sql := "SELECT notary_ts_to, root_id FROM " + rootsIndexTable +
		" WHERE partition_id = @partition_id" +
		" AND notary_ts_to >= @from_ts AND notary_ts_to < @to_ts"
	params := []map[string]interface{}{
		sqlParamStr("partition_id", strconv.Itoa(partition)),
		sqlParamInt("from_ts", fromTS),
		sqlParamInt("to_ts", toTS),
	}
	if after != nil {
		sql += " AND (notary_ts_to > @after_ts OR (notary_ts_to = @after_ts AND root_id > @after_root_id))"
		params = append(params,
			sqlParamInt("after_ts", after.notaryTsTo),
			sqlParamStr("after_root_id", after.rootID),
		)
	}
	sql += " ORDER BY notary_ts_to, root_id LIMIT " + strconv.Itoa(limit)

	resp, err := c.sqlQuery(ctx, sql, params)
	if err != nil {
		return nil, 0, err
	}
	rows := make([]windowRow, 0, len(resp.Rows))
	for _, row := range resp.Rows {
		if len(row.Values) < 2 {
			continue
		}
		notaryTsTo, ok1 := row.Values[0].asInt64()
		rootID, ok2 := row.Values[1].asString()
		if !ok1 || !ok2 {
			// A malformed row is skipped, not an error: the index is untrusted
			// and a bad row hides nothing, because a root it would have named
			// is recovered by the prev_root_id chain repair. A page made up
			// entirely of malformed rows is an error (see the cursor check).
			continue
		}
		row := windowRow{notaryTsTo: notaryTsTo, rootID: rootID}
		// The index is untrusted. A row outside the requested window, not after
		// the cursor, or out of order means the server ignored the query; reading
		// on could page forever over the same rows, so fail instead.
		if row.notaryTsTo < fromTS || row.notaryTsTo >= toTS {
			return nil, 0, fmt.Errorf("discovery index returned root %q with notary_ts_to %d outside the requested window [%d, %d)", rootID, notaryTsTo, fromTS, toTS)
		}
		prev := after
		if len(rows) > 0 {
			prev = &rows[len(rows)-1]
		}
		if prev != nil && !windowRowAfter(row, *prev) {
			return nil, 0, fmt.Errorf("discovery index returned root %q (notary_ts_to %d) not strictly after (%d, %q): the cursor did not advance", rootID, notaryTsTo, prev.notaryTsTo, prev.rootID)
		}
		rows = append(rows, row)
	}
	return rows, len(resp.Rows), nil
}

// windowRowAfter reports whether a sorts strictly after b in the index order,
// (notary_ts_to, root_id) ascending.
func windowRowAfter(a, b windowRow) bool {
	if a.notaryTsTo != b.notaryTsTo {
		return a.notaryTsTo > b.notaryTsTo
	}
	return a.rootID > b.rootID
}

// indexCursor streams partition's discovery-index rows whose notary_ts_to
// falls in [fromTS, toTS), ascending by (notary_ts_to, root_id), paginating via
// a keyset cursor one page at a time, so memory is one page.
type indexCursor struct {
	c            *ImmudbClient
	partition    int
	fromTS, toTS int64
	page         []windowRow
	after        *windowRow
	exhausted    bool
}

func (c *ImmudbClient) newIndexCursor(partition int, fromTS, toTS int64) *indexCursor {
	return &indexCursor{c: c, partition: partition, fromTS: fromTS, toTS: toTS}
}

// next returns the next index row, or ok=false at the end of the window.
func (ic *indexCursor) next(ctx context.Context) (windowRow, bool, error) {
	for len(ic.page) == 0 {
		if ic.exhausted {
			return windowRow{}, false, nil
		}
		page, rawRows, err := ic.c.queryRootsIndexPage(ctx, ic.partition, ic.fromTS, ic.toTS, ic.after, rootsWindowPageSize)
		if err != nil {
			return windowRow{}, false, fmt.Errorf("immudb: enumerate-roots-in-window: discovery index query failed: %w", err)
		}
		// Compare the raw row count: malformed rows dropped from page must
		// not make a full page look short and end enumeration early.
		if rawRows < rootsWindowPageSize {
			ic.exhausted = true
		} else if len(page) == 0 {
			return windowRow{}, false, fmt.Errorf("immudb: enumerate-roots-in-window: a full page of %d discovery-index rows was all malformed; cannot advance the cursor", rawRows)
		}
		if len(page) > 0 {
			last := page[len(page)-1]
			ic.after = &last
		}
		ic.page = page
	}
	row := ic.page[0]
	ic.page = ic.page[1:]
	return row, true, nil
}

// indexListsRoot reports whether the discovery index lists rootID at exactly
// notary_ts_to == ts. It is a point probe used to recognise a repeated listing
// without remembering every root-id seen.
func (c *ImmudbClient) indexListsRoot(ctx context.Context, partition int, ts int64, rootID string) (bool, error) {
	// Page through every root at this exact timestamp: more than one page of
	// roots can share a notary_ts_to, and a probe that read only the first
	// would wrongly report a root on a later page as not listed.
	var after *windowRow
	for {
		rows, rawRows, err := c.queryRootsIndexPage(ctx, partition, ts, ts+1, after, rootsWindowPageSize)
		if err != nil {
			return false, fmt.Errorf("immudb: enumerate-roots-in-window: discovery index query failed: %w", err)
		}
		for _, r := range rows {
			if r.rootID == rootID {
				return true, nil
			}
		}
		if rawRows < rootsWindowPageSize {
			return false, nil
		}
		if len(rows) == 0 {
			return false, fmt.Errorf("immudb: enumerate-roots-in-window: a full page of %d discovery-index rows at notary_ts_to=%d was all malformed; cannot advance the cursor", rawRows, ts)
		}
		last := rows[len(rows)-1]
		after = &last
	}
}

// fetchRoot fetches and decodes one root via verifiable/get. Returns (nil, nil)
// when the key is genuinely absent from the verified KV store (immudb's
// key-not-found answer), leaving the caller to decide what that absence means in
// its own context (a corrupted discovery-index row vs. a genuinely missing
// chain predecessor).
func (c *ImmudbClient) fetchRoot(ctx context.Context, rootID string) (*EnumeratedRoot, error) {
	entry, err := c.verifiableGet(ctx, rootID)
	if err != nil {
		return nil, fmt.Errorf("immudb: enumerate-roots-in-window: fetch of root %q failed: %w", rootID, err)
	}
	if entry == nil {
		return nil, nil
	}
	valueBytes, err := base64.StdEncoding.DecodeString(entry.Entry.Value)
	if err != nil {
		return nil, fmt.Errorf("immudb: enumerate-roots-in-window: malformed value for root %q: %w", rootID, err)
	}
	// The stored value is the verbatim serialized SignedEnvelope.
	root := decodeRootEnvelope(rootID, valueBytes)
	return &root, nil
}

// FetchRoot implements AnchorClient.FetchRoot. immudb keys a root by root_id
// alone, so the partition argument is unused here. It is not a gap in the checks:
// a root fetched for the wrong partition is caught by the signed partition field
// (see listingMismatchDetail) and, for a leading-edge predecessor, bound by its
// hash link to the first root of the window.
func (c *ImmudbClient) FetchRoot(ctx context.Context, _ int, rootID string) (*EnumeratedRoot, error) {
	return c.fetchRoot(ctx, rootID)
}

// namedByOrStart returns the root that named a walk's start, or the start
// itself when the walk began from the head pointer (no naming root).
func namedByOrStart(namedBy, start string) string {
	if namedBy != "" {
		return namedBy
	}
	return start
}
