//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNotaryClientLeaves(t *testing.T) {
	ns := newFakeNotaryServer(t)
	ns.leaves["root-1"] = []LeafRow{
		{ID: "a", Seq: 0, LeafIndex: 0, LeafHashB64: "aaaa"},
		{ID: "b", Seq: 1, LeafIndex: 1, LeafHashB64: "bbbb"},
	}
	rows, err := ns.client().Leaves(context.Background(), "root-1")
	require.NoError(t, err)
	require.Len(t, rows, 2)
	assert.Equal(t, "a", rows[0].ID)
	assert.Equal(t, int64(1), rows[1].LeafIndex)
}

func TestNotaryClientLeavesEmptyRoot(t *testing.T) {
	ns := newFakeNotaryServer(t)
	rows, err := ns.client().Leaves(context.Background(), "no-such-root")
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestNotaryClientRecordExistenceFoundAndMissing(t *testing.T) {
	ns := newFakeNotaryServer(t)
	authAbsent := true
	ns.existence["found-id"] = RecordExistenceRow{ID: "found-id", Found: true, LeafHashB64: "lh"}
	ns.existence["missing-id"] = RecordExistenceRow{ID: "missing-id", Found: false, AuthorizedAbsent: &authAbsent}
	ns.existence["unknown-id"] = RecordExistenceRow{ID: "unknown-id", Found: false, AuthorizedAbsent: nil}

	rows, err := ns.client().RecordExistence(context.Background(), []string{"found-id", "missing-id", "unknown-id"}, false)
	require.NoError(t, err)
	require.Len(t, rows, 3)

	byID := map[string]RecordExistenceRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	assert.True(t, byID["found-id"].Found)
	assert.Equal(t, "lh", byID["found-id"].LeafHashB64)

	assert.False(t, byID["missing-id"].Found)
	require.NotNil(t, byID["missing-id"].AuthorizedAbsent)
	assert.True(t, *byID["missing-id"].AuthorizedAbsent)

	assert.False(t, byID["unknown-id"].Found)
	assert.Nil(t, byID["unknown-id"].AuthorizedAbsent, "an undetermined authorization must decode as nil, never default to true or false")
}

func TestNotaryClientRecordExistenceEmptyIDsIsNoop(t *testing.T) {
	ns := newFakeNotaryServer(t)
	rows, err := ns.client().RecordExistence(context.Background(), nil, false)
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestNotaryClientRecordExistenceContentAndSkip(t *testing.T) {
	ns := newFakeNotaryServer(t)
	ns.existence["found-id"] = RecordExistenceRow{ID: "found-id", Found: true, LeafHashB64: "lh"}

	rows, err := ns.client().RecordExistence(context.Background(), []string{"found-id"}, false)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, gzipB64(t, recordPBFor("found-id")), rows[0].RecordPBGzB64, "the stored bytes are parsed through verbatim")
	assert.False(t, ns.skipSeen.Load(), "skip_content is not sent unless requested")

	rows, err = ns.client().RecordExistence(context.Background(), []string{"found-id"}, true)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Empty(t, rows[0].RecordPBGzB64)
	assert.True(t, ns.skipSeen.Load())
}

func TestNotaryClientNoDoubleSlashURL(t *testing.T) {
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uris = append(uris, r.RequestURI)
	}))
	defer srv.Close()
	for _, base := range []string{srv.URL + "/", srv.URL + "/prefix/"} {
		c := &NotaryClient{BaseURL: base}
		_, err := c.Leaves(context.Background(), "a b")
		require.NoError(t, err)
	}
	assert.Equal(t, []string{"/api/v1/notary/leaves?root_id=a+b", "/prefix/api/v1/notary/leaves?root_id=a+b"}, uris)
}

func nd(lines ...string) *http.Response {
	return &http.Response{Body: io.NopCloser(strings.NewReader(strings.Join(lines, "\n") + "\n"))}
}

func TestReadNDJSONOversizedLineAndBodyCaps(t *testing.T) {
	big := `{"id":"abc","record_pb_gz":"` + strings.Repeat("A", 5000) + `"}`
	var rows, over []string
	err := readNDJSON(nd(`{"id":"x"}`, big, `{"id":"y"}`), ndjsonLimits{maxLineBytes: 1000, maxBodyBytes: 1 << 20},
		func(m map[string]interface{}) error { s, _ := getString(m, "id"); rows = append(rows, s); return nil },
		func(p []byte) error { over = append(over, oversizedRowID(p)); return nil })
	require.NoError(t, err)
	assert.Equal(t, []string{"x", "y"}, rows)
	assert.Equal(t, []string{"abc"}, over)

	// nil onOversize aborts; total body cap aborts.
	err = readNDJSON(nd(big), ndjsonLimits{maxLineBytes: 1000, maxBodyBytes: 1 << 20}, func(map[string]interface{}) error { return nil }, nil)
	require.Error(t, err)
	err = readNDJSON(nd(`{"id":"x"}`, `{"id":"y"}`), ndjsonLimits{maxLineBytes: 1000, maxBodyBytes: 15}, func(map[string]interface{}) error { return nil }, nil)
	require.ErrorContains(t, err, "too large")
}

func TestScanOversizedRecordLineIsFindingNotAbort(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	ns.content[idFor(0, 0)] = strings.Repeat("A", maxExistenceLineBytes+1024)
	result, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, result.ExitCode)
	var found bool
	for _, f := range result.Findings {
		if f.Kind == "record-content" && strings.Contains(f.Detail, "on the wire") {
			found = true
		}
	}
	assert.True(t, found, "%+v", result.Findings)
	for _, f := range result.Findings {
		assert.NotEqual(t, KindRecordExistence, f.Kind, "an oversized row is one content finding, not also an altered-leaf-hash one: %+v", f)
	}
}

// serveRaw returns a client for a server that answers every request with body.
func serveRaw(t *testing.T, body string) *NotaryClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return &NotaryClient{BaseURL: srv.URL}
}

// The notary's responses are untrusted: a leaf row that lacks a required field,
// or carries an id too long to be a record id, is an error, not a zero value or
// a megabyte kept in memory and echoed into findings.
func TestNotaryClientLeavesRejectsMalformedRows(t *testing.T) {
	good := `"id":"a","seq":0,"leaf_index":0,"leaf_hash_b64":"aaaa"`
	cases := map[string]string{
		"missing id":        `{"seq":0,"leaf_index":0,"leaf_hash_b64":"aaaa"}`,
		"empty id":          `{"id":"","seq":0,"leaf_index":0,"leaf_hash_b64":"aaaa"}`,
		"missing seq":       `{"id":"a","leaf_index":0,"leaf_hash_b64":"aaaa"}`,
		"mistyped seq":      `{"id":"a","seq":"abc","leaf_index":0,"leaf_hash_b64":"aaaa"}`,
		"missing leaf_idx":  `{"id":"a","seq":0,"leaf_hash_b64":"aaaa"}`,
		"missing leaf hash": `{"id":"a","seq":0,"leaf_index":0}`,
		"oversized id":      `{"id":"` + strings.Repeat("x", maxRecordIDBytes+1) + `","seq":0,"leaf_index":0,"leaf_hash_b64":"aaaa"}`,
	}
	for name, row := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := serveRaw(t, "{"+good+"}\n"+row+"\n").Leaves(context.Background(), "root-1")
			require.Error(t, err)
		})
	}

	rows, err := serveRaw(t, `{`+good+`}`+"\n").Leaves(context.Background(), "root-1")
	require.NoError(t, err)
	assert.Len(t, rows, 1)
}

func TestNotaryClientRecordExistenceRejectsOversizedID(t *testing.T) {
	long := strings.Repeat("x", maxRecordIDBytes+1)
	_, err := serveRaw(t, `{"id":"`+long+`","found":false}`+"\n").RecordExistence(context.Background(), []string{"a"}, true)
	require.ErrorContains(t, err, "over the")

	// An oversized line's id is read from its prefix, and only if it is plausible.
	assert.Equal(t, "", oversizedRowID([]byte(`{"id":"`+long+`","record_pb_gz":"AAAA`)))
	assert.Equal(t, "abc", oversizedRowID([]byte(`{"id":"abc","record_pb_gz":"AAAA`)))
}
