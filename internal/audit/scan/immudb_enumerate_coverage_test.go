//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImmudbTypedErrorMessages(t *testing.T) {
	assert.Contains(t, (&IndexedRootMissingError{Partition: 2, RootID: "r"}).Error(), `lists root "r" in partition 2`)
	assert.Contains(t, (&AbsentPredecessorError{PredecessorID: "p", NamedBy: "n"}).Error(), `predecessor root-id "p"`)
	assert.Equal(t, "immudb: enumerate-roots-in-window: partition 3: why",
		(&ChainInconsistencyError{Partition: 3, Detail: "why"}).Error())
}

// hooked wraps a fake chain-walk server's transport with fn.
func hooked(url string, fn func(path, key string, body []byte, n int) *scripted) *ImmudbClient {
	return &ImmudbClient{
		BaseURL:    url,
		HTTPClient: &http.Client{Transport: &scriptTransport{next: http.DefaultTransport, fn: fn}},
	}
}

func fetchBoom(key string, nth int) func(path, k string, body []byte, n int) *scripted {
	return func(path, k string, _ []byte, n int) *scripted {
		if path == "/api/db/verifiable/get" && k == key && n == nth {
			return &scripted{err: errors.New("boom")}
		}
		return nil
	}
}

// drain pulls until the first error, then checks the error is sticky.
func drainExpectingError(t *testing.T, c *ImmudbClient, ctx context.Context) error {
	t.Helper()
	it, err := c.EnumerateRootsInWindow(ctx, 0, 0, 10_000)
	require.NoError(t, err)
	for {
		_, ok, err := it.Next(ctx)
		if err != nil {
			_, ok2, err2 := it.Next(ctx)
			assert.False(t, ok2)
			assert.Equal(t, err, err2, "a failed stream keeps failing")
			return err
		}
		require.True(t, ok, "stream ended without the expected error")
	}
}

func TestImmudbEnumerateInfrastructureFailures(t *testing.T) {
	kp := genTestKeyPair(t)
	ctx := headAuthCtx(kp)
	ids, kv := chainOf(t, kp, 3)
	a, b, c := ids[0], ids[1], ids[2]

	t.Run("anchor-head lookup", func(t *testing.T) {
		srv := newFakeImmudbChainWalkServer(t, kv, nil)
		defer srv.Close()
		err := drainExpectingError(t, hooked(srv.URL, fetchBoom(latestPtrKey(0), 1)), ctx)
		assert.Contains(t, err.Error(), "anchor-head lookup failed")
	})

	t.Run("discovery index query", func(t *testing.T) {
		srv := newFakeImmudbChainWalkServer(t, kv, nil)
		defer srv.Close()
		err := drainExpectingError(t, hooked(srv.URL, func(path, _ string, _ []byte, _ int) *scripted {
			if path == "/api/db/sqlquery" {
				return &scripted{code: 500}
			}
			return nil
		}), ctx)
		assert.Contains(t, err.Error(), "discovery index query failed")
	})

	t.Run("fetch of an indexed root", func(t *testing.T) {
		srv := newFakeImmudbChainWalkServer(t, kv, []windowRow{{notaryTsTo: 100, rootID: a}})
		defer srv.Close()
		err := drainExpectingError(t, hooked(srv.URL, fetchBoom(a, 1)), ctx)
		assert.Contains(t, err.Error(), "fetch of root")
	})

	t.Run("probe for a repeated listing", func(t *testing.T) {
		// A is indexed at a timestamp other than its signed one (100), inside the
		// window, so the stream probes whether the index also lists it at 100.
		srv := newFakeImmudbChainWalkServer(t, kv, []windowRow{{notaryTsTo: 150, rootID: a}})
		defer srv.Close()
		err := drainExpectingError(t, hooked(srv.URL, func(path, _ string, _ []byte, n int) *scripted {
			if path == "/api/db/sqlquery" && n >= 2 {
				return &scripted{code: 500}
			}
			return nil
		}), ctx)
		assert.Contains(t, err.Error(), "discovery index query failed")
	})

	t.Run("fetch of the head root in the tail walk", func(t *testing.T) {
		srv := newFakeImmudbChainWalkServer(t, kv, nil)
		defer srv.Close()
		err := drainExpectingError(t, hooked(srv.URL, fetchBoom(c, 1)), ctx)
		assert.Contains(t, err.Error(), "fetch of root")
	})

	t.Run("fetch of a predecessor during the walk", func(t *testing.T) {
		srv := newFakeImmudbChainWalkServer(t, kv, nil)
		defer srv.Close()
		err := drainExpectingError(t, hooked(srv.URL, fetchBoom(b, 1)), ctx)
		assert.Contains(t, err.Error(), "fetch of root")
	})

	t.Run("re-fetch of a recovered gap root", func(t *testing.T) {
		// The walk fetches each hop once; yielding re-fetches it, and that
		// second fetch fails.
		srv := newFakeImmudbChainWalkServer(t, kv, nil)
		defer srv.Close()
		err := drainExpectingError(t, hooked(srv.URL, fetchBoom(a, 2)), ctx)
		assert.Contains(t, err.Error(), "fetch of root")
	})
}

func TestImmudbEnumerateTailWalkAbsentPredecessor(t *testing.T) {
	kp := genTestKeyPair(t)
	// The head's root names a predecessor the anchor does not hold.
	orphan := buildSignedRoot(t, kp, []byte("h"), 0, 1, 1, 1, 1, 200, "vanished", []byte("p"))
	oid := rootID(t, orphan)
	kv := map[string]string{
		oid:             rootJSON(t, orphan),
		latestPtrKey(0): latestPtrJSON(t, kp, oid, 1, 200),
	}
	srv := newFakeImmudbChainWalkServer(t, kv, nil)
	defer srv.Close()

	err := drainExpectingError(t, &ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp))
	var absent *AbsentPredecessorError
	require.ErrorAs(t, err, &absent)
	assert.Equal(t, "vanished", absent.PredecessorID)
}

func TestImmudbEnumerateChainWalkDetectsCycle(t *testing.T) {
	kp := genTestKeyPair(t)
	// Two roots stored under keys that name each other as predecessor.
	one := buildSignedRoot(t, kp, []byte("h1"), 0, 1, 1, 1, 1, 200, "k2", []byte("h2"))
	two := buildSignedRoot(t, kp, []byte("h2"), 0, 1, 1, 0, 0, 100, "k1", []byte("h1"))
	kv := map[string]string{
		"k1":            rootJSON(t, one),
		"k2":            rootJSON(t, two),
		latestPtrKey(0): latestPtrJSON(t, kp, "k1", 1, 200),
	}
	srv := newFakeImmudbChainWalkServer(t, kv, nil)
	defer srv.Close()

	err := drainExpectingError(t, &ImmudbClient{BaseURL: srv.URL}, headAuthCtx(kp))
	assert.Contains(t, err.Error(), "prev_root_id cycle")
}

func TestImmudbFirstRootAtOrAfter(t *testing.T) {
	ctx := context.Background()
	kp := genTestKeyPair(t)
	root := buildSignedRoot(t, kp, []byte("h"), 0, 1, 1, 0, 0, 100, "", nil)
	id := rootID(t, root)
	srv := newFakeImmudbChainWalkServer(t, map[string]string{id: rootJSON(t, root)}, nil)
	defer srv.Close()
	// The fake server's index only answers window queries, so script the
	// point query FirstRootAtOrAfter issues.
	rowFor := func(rid string) func(path, key string, body []byte, n int) *scripted {
		return func(path, _ string, _ []byte, _ int) *scripted {
			if path == "/api/db/sqlquery" {
				return &scripted{code: 200, body: `{"rows":[{"values":[{"n":"100"},{"s":"` + rid + `"}]}]}`}
			}
			return nil
		}
	}

	got, err := hooked(srv.URL, rowFor(id)).FirstRootAtOrAfter(ctx, 0, 50)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, id, got.RootID)

	none, err := hooked(srv.URL, func(path, _ string, _ []byte, _ int) *scripted {
		if path == "/api/db/sqlquery" {
			return &scripted{code: 200, body: `{"rows":[]}`}
		}
		return nil
	}).FirstRootAtOrAfter(ctx, 0, 500)
	require.NoError(t, err)
	assert.Nil(t, none)

	_, err = hooked(srv.URL, func(path, k string, body []byte, n int) *scripted {
		if r := rowFor(id)(path, k, body, n); r != nil {
			return r
		}
		return fetchBoom(id, 1)(path, k, body, n)
	}).FirstRootAtOrAfter(ctx, 0, 50)
	require.Error(t, err)
}
