//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"encoding/base64"
	"encoding/json"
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

	"github.com/manetu/policyengine/pkg/audit/verify"
)

func TestParseTxHeaderRejectsNonEmptyMetadata(t *testing.T) {
	h := immudbTxHeader{EH: "AAAA", Metadata: []byte(`{"foo":"bar"}`)}
	_, err := parseTxHeader(h)
	assert.Error(t, err, "a header with non-empty metadata is not ALH-recomputable from its JSON projection and must fail closed")
}

func TestParseTxHeaderRequiresEH(t *testing.T) {
	h := immudbTxHeader{}
	_, err := parseTxHeader(h)
	assert.Error(t, err)
}

func TestLatestPtrKeyMatchesReferenceConvention(t *testing.T) {
	assert.Equal(t, "partition-3-latest", latestPtrKey(3))
}

// fakeImmudbSQLServer is a minimal httptest.Server implementing just enough
// of immudb's REST gateway (/api/login, /api/db/sqlquery) to drive
// queryRootsIndexPage/rootsInWindow's pagination logic
// directly against real HTTP round-trips, without the full
// verifiable/get cryptographic machinery EnumerateRootsInWindow also needs
// (that end-to-end path is exercised via fakeAnchorClient at the scan level
// instead; a real-immudb integration test remains deferred).
// It reads rootsWindowPageSize directly rather than
// parsing "LIMIT n" out of the request SQL text, since both live in the same
// test process.
func newFakeImmudbSQLServer(t *testing.T, rows []windowRow) *httptest.Server {
	t.Helper()
	sorted := make([]windowRow, len(rows))
	copy(sorted, rows)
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
	return httptest.NewServer(mux)
}

func TestImmudbRootsInWindowPaginatesWithoutSkipOrDuplicateOnTie(t *testing.T) {
	origPageSize := rootsWindowPageSize
	rootsWindowPageSize = 2
	defer func() { rootsWindowPageSize = origPageSize }()

	// Two rows share notary_ts_to=100 -- the composite (notary_ts_to,
	// root_id) keyset cursor must not skip or duplicate either one across
	// the page boundary this tie sits on.
	rows := []windowRow{
		{notaryTsTo: 100, rootID: "root-a"},
		{notaryTsTo: 100, rootID: "root-b"},
		{notaryTsTo: 200, rootID: "root-c"},
		{notaryTsTo: 300, rootID: "root-d"},
		{notaryTsTo: 300, rootID: "root-e"},
	}
	srv := newFakeImmudbSQLServer(t, rows)
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	got, err := indexRootIDs(context.Background(), client, 0, 0, 1000)
	require.NoError(t, err)
	assert.Equal(t, []string{"root-a", "root-b", "root-c", "root-d", "root-e"}, got)
}

// newFakeImmudbKVServer is a minimal httptest.Server implementing just
// enough of immudb's REST gateway (/api/login, /api/db/verifiable/get) to
// drive AnchorHead's notary-ts-to round-trip over a real
// HTTP call, without the full ALH/inclusion-proof verification machinery
// AnchorHead itself never touches (it only reads entry.value).
func newFakeImmudbKVServer(t *testing.T, kv map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"token":"tok"}`)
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

func TestImmudbAnchorHeadRoundTrip(t *testing.T) {
	kp := genTestKeyPair(t)
	body := kp.signedHead(0, AnchorPointer{RootID: "root-z", ToSeq: 42, NotaryTsTo: 99999, HeadTs: 100500}).Envelope
	srv := newFakeImmudbKVServer(t, map[string]string{"partition-0-latest": string(body)})
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	head, err := client.AnchorHead(context.Background(), 0)
	require.NoError(t, err)
	require.NotNil(t, head)
	assert.Equal(t, "root-z", head.RootID)
	assert.Equal(t, int64(42), head.ToSeq)
	assert.Equal(t, int64(99999), head.NotaryTsTo)
	assert.Equal(t, int64(100500), head.HeadTs)
	_, verr := verify.VerifyEnvelope(kp.ring, head.Envelope, verify.HeadPayloadType)
	assert.NoError(t, verr, "the stored envelope is carried through verbatim")
	assert.Equal(t, body, head.Envelope)
}

// Both backends share one structural parser: the same inputs are rejected.
func TestImmudbAnchorHeadRejectsMalformed(t *testing.T) {
	for name, val := range malformedHeadBodies(t) {
		t.Run(name, func(t *testing.T) {
			srv := newFakeImmudbKVServer(t, map[string]string{"partition-0-latest": val})
			defer srv.Close()
			client := &ImmudbClient{BaseURL: srv.URL}
			head, err := client.AnchorHead(context.Background(), 0)
			require.Error(t, err)
			assert.Nil(t, head)
			var malformed *MalformedHeadError
			require.ErrorAs(t, err, &malformed)
			assert.Equal(t, 0, malformed.Partition)
			assert.NotEmpty(t, malformed.Detail)
		})
	}
}

func TestImmudbAnchorHeadNilWhenNeverAnchored(t *testing.T) {
	srv := newFakeImmudbKVServer(t, map[string]string{})
	defer srv.Close()

	client := &ImmudbClient{BaseURL: srv.URL}
	head, err := client.AnchorHead(context.Background(), 5)
	require.NoError(t, err)
	assert.Nil(t, head)
}

// TestKeyNotFoundMatchesTheRealImmudbMessage pins the exact response the real
// immudb (1.11) gives for a missing key from verifiable/get: HTTP 500 with the
// storage layer's "tbtree: key not found". The fakes elsewhere in this package
// answer with the bare phrase, which is how an exact-match tightening of this
// check passed every unit test while aborting a scan of a partition that had never
// anchored (no latest-pointer key) against a real server.
func TestKeyNotFoundMatchesTheRealImmudbMessage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		resp httpResult
		want bool
	}{
		{"real immudb wrapped message", httpResult{500, []byte(`{"error":"tbtree: key not found","code":2,"message":"tbtree: key not found"}`)}, true},
		{"bare phrase in error", httpResult{500, []byte(`{"error":"key not found"}`)}, true},
		{"bare phrase in message", httpResult{400, []byte(`{"message":"Key Not Found"}`)}, true},
		{"404", httpResult{404, nil}, true},
		{"200 is never not-found", httpResult{200, []byte(`{"error":"key not found"}`)}, false},
		{"phrase only contained, not the message", httpResult{500, []byte(`{"error":"permission denied: key not found in policy"}`)}, false},
		{"phrase in an unrelated field", httpResult{500, []byte(`{"error":"internal","detail":"key not found"}`)}, false},
		{"not json", httpResult{500, []byte(`tbtree: key not found`)}, false},
		{"other server error", httpResult{500, []byte(`{"error":"database does not exist"}`)}, false},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, keyNotFound(c.resp))
		})
	}
}

func TestTokenRejected(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		resp httpResult
		want bool
	}{
		{"401", httpResult{401, nil}, true},
		// The response a real immudb (1.11) gives once --token-expiry-time passes.
		{"real immudb expired token", httpResult{403, []byte(`{"code":7,"message":"token has expired: token validation error","details":[]}`)}, true},
		{"expired token in error field", httpResult{403, []byte(`{"error":"Token Has Expired"}`)}, true},
		{"403 permission denied", httpResult{403, []byte(`{"code":7,"message":"permission denied"}`)}, false},
		{"403 not json", httpResult{403, []byte(`token has expired`)}, false},
		{"200", httpResult{200, []byte(`{"message":"token has expired"}`)}, false},
		{"500", httpResult{500, []byte(`{"message":"token has expired"}`)}, false},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, tokenRejected(c.resp))
		})
	}
}

// A scan can outlive immudb's token lifetime: an expired token (immudb answers
// 403, not 401) must lead to a fresh login and a retry, not abort the scan.
func TestImmudbCallRefreshesExpiredToken(t *testing.T) {
	for name, reject := range map[string]func(http.ResponseWriter){
		"401": func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) },
		"403 token expired": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"code":7,"message":"token has expired: token validation error"}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			logins := 0
			mux := http.NewServeMux()
			mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
				logins++
				_, _ = fmt.Fprintf(w, `{"token":"tok%d"}`, logins)
			})
			mux.HandleFunc("/api/db/sqlquery", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") == "Bearer tok1" {
					reject(w)
					return
				}
				_, _ = fmt.Fprint(w, `{"rows":[]}`)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			c := &ImmudbClient{BaseURL: srv.URL}
			resp, err := c.callWithRefresh(context.Background(), srv.URL+"/api/db/sqlquery", []byte(`{}`))
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, resp.status)
			assert.Equal(t, 2, logins, "the rejected token is replaced by a fresh login")
		})
	}
}

func TestImmudbPaginationSurvivesMalformedRow(t *testing.T) {
	origPageSize := rootsWindowPageSize
	rootsWindowPageSize = 2
	defer func() { rootsWindowPageSize = origPageSize }()

	str := func(v string) sqlValue { return sqlValue{S: &v} }
	num := func(v string) sqlValue { return sqlValue{N: &v} }
	type sqlRow struct {
		Values []sqlValue `json:"values"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, `{"token":"tok"}`) })
	mux.HandleFunc("/api/db/sqlquery", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		resp := struct {
			Rows []sqlRow `json:"rows"`
		}{}
		if !strings.Contains(string(b), "after_ts") {
			// full page of 2 raw rows, one malformed (dropped)
			resp.Rows = []sqlRow{{Values: []sqlValue{str("junk")}}, {Values: []sqlValue{num("10"), str("r1")}}}
		} else {
			resp.Rows = []sqlRow{{Values: []sqlValue{num("20"), str("r2")}}}
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ids, err := indexRootIDs(context.Background(), &ImmudbClient{BaseURL: srv.URL}, 0, 0, 100)
	require.NoError(t, err)
	assert.Equal(t, []string{"r1", "r2"}, ids)
}

func TestImmudbURLBuilding(t *testing.T) {
	var uris []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.RequestURI)
		_, _ = fmt.Fprint(w, `{"token":"tok"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &ImmudbClient{BaseURL: srv.URL + "/", Database: "my db/x"}
	_, err := c.doLogin(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"/api/login", "/api/db/use/my%20db%2Fx"}, uris)
}

// newStubbornImmudbSQLServer answers every discovery-index query with the same
// fixed page, ignoring the window and the cursor, as a hostile or broken server
// might.
func newStubbornImmudbSQLServer(t *testing.T, page []windowRow) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"token":"tok"}`)
	})
	mux.HandleFunc("/api/db/sqlquery", func(w http.ResponseWriter, _ *http.Request) {
		type sqlRow struct {
			Values []sqlValue `json:"values"`
		}
		resp := struct {
			Rows []sqlRow `json:"rows"`
		}{}
		for _, row := range page {
			ts, id := strconv.FormatInt(row.notaryTsTo, 10), row.rootID
			resp.Rows = append(resp.Rows, sqlRow{Values: []sqlValue{{N: &ts}, {S: &id}}})
		}
		require.NoError(t, json.NewEncoder(w).Encode(resp))
	})
	return httptest.NewServer(mux)
}

// A server that keeps returning the same full page must end the scan with an
// error, not keep it paging forever.
func TestImmudbIndexCursorMustAdvance(t *testing.T) {
	origPageSize := rootsWindowPageSize
	rootsWindowPageSize = 2
	defer func() { rootsWindowPageSize = origPageSize }()

	srv := newStubbornImmudbSQLServer(t, []windowRow{{notaryTsTo: 100, rootID: "root-a"}, {notaryTsTo: 100, rootID: "root-b"}})
	defer srv.Close()
	client := &ImmudbClient{BaseURL: srv.URL}

	_, err := indexRootIDs(context.Background(), client, 0, 0, 1000)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not advance")

	// The same guard covers the point probe, which pages through one timestamp.
	_, err = client.indexListsRoot(context.Background(), 0, 100, "root-z")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not advance")
}

func TestImmudbIndexRowsMustLieInTheRequestedWindow(t *testing.T) {
	srv := newStubbornImmudbSQLServer(t, []windowRow{{notaryTsTo: 5000, rootID: "root-late"}})
	defer srv.Close()
	client := &ImmudbClient{BaseURL: srv.URL}

	_, err := indexRootIDs(context.Background(), client, 0, 0, 1000)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outside the requested window")
}
