//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sqlAnswer(body string) func(path, key string, _ []byte, n int) *scripted {
	return func(path, _ string, _ []byte, _ int) *scripted {
		if path == "/api/db/sqlquery" {
			return &scripted{code: 200, body: body}
		}
		return nil
	}
}

func TestNamedByOrStart(t *testing.T) {
	assert.Equal(t, "named", namedByOrStart("named", "start"))
	assert.Equal(t, "start", namedByOrStart("", "start"))
}

func TestSQLValueAsInt64RejectsNonNumbers(t *testing.T) {
	bad := "not-a-number"
	_, ok := sqlValue{N: &bad}.asInt64()
	assert.False(t, ok)
	_, ok = sqlValue{}.asInt64()
	assert.False(t, ok)
	_, ok = sqlValue{}.asString()
	assert.False(t, ok)
}

func TestImmudbFetchRootAndFetchFailures(t *testing.T) {
	ctx := context.Background()
	kp := genTestKeyPair(t)
	root := buildSignedRoot(t, kp, []byte("h"), 0, 1, 1, 0, 0, 100, "", nil)
	id := rootID(t, root)
	srv := newFakeImmudbChainWalkServer(t, map[string]string{id: rootJSON(t, root)}, nil)
	defer srv.Close()

	// FetchRoot ignores the partition: immudb keys a root by root_id alone.
	c := &ImmudbClient{BaseURL: srv.URL}
	got, err := c.FetchRoot(ctx, 99, id)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, id, got.RootID)
	missing, err := c.FetchRoot(ctx, 0, "no-such-root")
	require.NoError(t, err)
	assert.Nil(t, missing)

	failing := scriptedClient(failGet("r", &scripted{err: errors.New("boom")}))
	_, err = failing.FetchRoot(ctx, 0, "r")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `fetch of root "r" failed`)

	badValue := scriptedClient(failGet("r", &scripted{code: 200, body: `{"entry":{"value":"!!!"}}`}))
	_, err = badValue.FetchRoot(ctx, 0, "r")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `malformed value for root "r"`)
}

func TestImmudbQueryRootsIndexPageFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("sql error", func(t *testing.T) {
		c := scriptedClient(func(path, _ string, _ []byte, _ int) *scripted {
			if path == "/api/db/sqlquery" {
				return &scripted{code: 500, body: "x"}
			}
			return nil
		})
		_, _, err := c.queryRootsIndexPage(ctx, 0, 0, 10, nil, 5)
		require.Error(t, err)
		_, err = indexRootIDs(ctx, c, 0, 0, 10)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "discovery index query failed")
		_, err = c.indexListsRoot(ctx, 0, 5, "x")
		require.Error(t, err)
		_, err = c.FirstRootAtOrAfter(ctx, 0, 5)
		require.Error(t, err)
	})

	t.Run("malformed rows are skipped", func(t *testing.T) {
		// A row with a string where the timestamp belongs, and one with a
		// number where the id belongs; neither is an error on a short page.
		c := scriptedClient(sqlAnswer(`{"rows":[{"values":[{"s":"x"},{"s":"a"}]},{"values":[{"n":"5"},{"n":"6"}]},{"values":[{"n":"5"},{"s":"ok"}]}]}`))
		rows, raw, err := c.queryRootsIndexPage(ctx, 0, 0, 10, nil, 5)
		require.NoError(t, err)
		assert.Equal(t, 3, raw)
		assert.Equal(t, []windowRow{{notaryTsTo: 5, rootID: "ok"}}, rows)
	})

	t.Run("row outside the window", func(t *testing.T) {
		c := scriptedClient(sqlAnswer(`{"rows":[{"values":[{"n":"50"},{"s":"a"}]}]}`))
		_, _, err := c.queryRootsIndexPage(ctx, 0, 0, 10, nil, 5)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "outside the requested window")
	})

	t.Run("cursor does not advance", func(t *testing.T) {
		c := scriptedClient(sqlAnswer(`{"rows":[{"values":[{"n":"5"},{"s":"b"}]},{"values":[{"n":"5"},{"s":"a"}]}]}`))
		_, _, err := c.queryRootsIndexPage(ctx, 0, 0, 10, nil, 5)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not advance")

		after := &windowRow{notaryTsTo: 5, rootID: "z"}
		c = scriptedClient(sqlAnswer(`{"rows":[{"values":[{"n":"5"},{"s":"b"}]}]}`))
		_, _, err = c.queryRootsIndexPage(ctx, 0, 0, 10, after, 5)
		require.Error(t, err)
	})
}

func TestImmudbIndexFullPageOfMalformedRowsIsAnError(t *testing.T) {
	ctx := context.Background()
	old := rootsWindowPageSize
	rootsWindowPageSize = 2
	defer func() { rootsWindowPageSize = old }()

	bad := `{"rows":[{"values":[{"s":"x"},{"s":"a"}]},{"values":[{"s":"y"},{"s":"b"}]}]}`
	c := scriptedClient(sqlAnswer(bad))
	_, err := indexRootIDs(ctx, c, 0, 0, 10)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "was all malformed")

	_, err = c.indexListsRoot(ctx, 0, 5, "a")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "was all malformed")
}

func TestImmudbIndexListsRootAbsentOnShortPage(t *testing.T) {
	c := scriptedClient(sqlAnswer(`{"rows":[{"values":[{"n":"5"},{"s":"other"}]}]}`))
	listed, err := c.indexListsRoot(context.Background(), 0, 5, "wanted")
	require.NoError(t, err)
	assert.False(t, listed)
}

func TestImmudbSQLQueryTransportAndDecodeFailures(t *testing.T) {
	ctx := context.Background()
	c := scriptedClient(func(path, _ string, _ []byte, _ int) *scripted {
		if path == "/api/db/sqlquery" {
			return &scripted{err: errors.New("boom")}
		}
		return nil
	})
	_, err := c.sqlQuery(ctx, "SELECT 1", nil)
	require.Error(t, err)

	c = scriptedClient(sqlAnswer("{"))
	_, err = c.sqlQuery(ctx, "SELECT 1", []map[string]interface{}{sqlParamStr("a", "b")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "response decode failed")
}
