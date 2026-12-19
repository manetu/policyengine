//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sleepRecorder replaces the client's wait: it records each requested delay and
// returns at once (or returns err, to model a cancelled context).
type sleepRecorder struct {
	mu  sync.Mutex
	got []time.Duration
	err error
}

func (r *sleepRecorder) sleep(_ context.Context, d time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, d)
	return r.err
}

func (r *sleepRecorder) delays() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.got...)
}

func retryClient(srv *httptest.Server, rec *sleepRecorder) *NotaryClient {
	return &NotaryClient{BaseURL: srv.URL, HTTPClient: srv.Client(), sleep: rec.sleep}
}

const oneLeaf = `{"id":"a","seq":0,"leaf_index":0,"leaf_hash_b64":"aaaa"}` + "\n"

func TestNotaryClientRetriesLeavesOnBusy503(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if atomic.AddInt32(&calls, 1) <= 2 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"busy"}`)
			return
		}
		_, _ = io.WriteString(w, oneLeaf)
	}))
	defer srv.Close()
	rec := &sleepRecorder{}

	rows, err := retryClient(srv, rec).Leaves(context.Background(), "root-1")

	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "a", rows[0].ID)
	assert.EqualValues(t, 3, atomic.LoadInt32(&calls), "two refusals, then the answer")
	assert.Equal(t, []time.Duration{2 * time.Second, 2 * time.Second}, rec.delays(),
		"each wait is the advertised Retry-After")
}

func TestNotaryClientRetriesRecordExistenceWithTheSameBody(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		n := len(bodies)
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // no Retry-After
			return
		}
		_, _ = io.WriteString(w, `{"id":"x","found":true,"leaf_hash_b64":"lh"}`+"\n"+`{"id":"y","found":false}`+"\n")
	}))
	defer srv.Close()
	rec := &sleepRecorder{}

	rows, err := retryClient(srv, rec).RecordExistence(context.Background(), []string{"x", "y"}, true)

	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Len(t, bodies, 2)
	assert.Equal(t, bodies[0], bodies[1], "the POST body is sent again, in full, on the retry")
	assert.Contains(t, bodies[1], `"ids":["x","y"]`)
	assert.Contains(t, bodies[1], `"skip_content":true`)
	assert.Equal(t, []time.Duration{notaryDefaultRetryDelay}, rec.delays(), "no Retry-After: the default wait")
}

func TestNotaryClientGivesUpAfterTheMaximumAttempts(t *testing.T) {
	for name, call := range map[string]func(c *NotaryClient) error{
		"leaves": func(c *NotaryClient) error {
			_, err := c.Leaves(context.Background(), "root-1")
			return err
		},
		"record-existence": func(c *NotaryClient) error {
			_, err := c.RecordExistence(context.Background(), []string{"a"}, false)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				atomic.AddInt32(&calls, 1)
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer srv.Close()
			rec := &sleepRecorder{}

			err := call(retryClient(srv, rec))

			require.Error(t, err)
			assert.Contains(t, err.Error(), "status 503")
			assert.Contains(t, err.Error(), fmt.Sprintf("after %d attempts", notaryMaxAttempts))
			assert.EqualValues(t, notaryMaxAttempts, atomic.LoadInt32(&calls))
			assert.Len(t, rec.delays(), notaryMaxAttempts-1, "it waits between attempts, not after the last")
		})
	}
}

func TestNotaryClientDoesNotRetryOtherStatuses(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 429, 500, 502, 504} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				atomic.AddInt32(&calls, 1)
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(status)
			}))
			defer srv.Close()
			rec := &sleepRecorder{}

			_, err := retryClient(srv, rec).Leaves(context.Background(), "root-1")

			require.Error(t, err)
			assert.Contains(t, err.Error(), fmt.Sprintf("status %d", status))
			assert.NotContains(t, err.Error(), "attempts", "a single attempt is not annotated")
			assert.EqualValues(t, 1, atomic.LoadInt32(&calls), "only a 503 is retried")
			assert.Empty(t, rec.delays())
		})
	}
}

func TestNotaryClientCapsAndDefaultsTheWait(t *testing.T) {
	for name, tc := range map[string]struct {
		header string
		want   time.Duration
	}{
		"huge is capped":     {"3600", notaryMaxRetryDelay},
		"garbage is default": {"soon", notaryDefaultRetryDelay},
		"negative=default":   {"-5", notaryDefaultRetryDelay},
		"zero is honoured":   {"0", 0},
	} {
		t.Run(name, func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if atomic.AddInt32(&calls, 1) == 1 {
					w.Header().Set("Retry-After", tc.header)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_, _ = io.WriteString(w, oneLeaf)
			}))
			defer srv.Close()
			rec := &sleepRecorder{}

			_, err := retryClient(srv, rec).Leaves(context.Background(), "root-1")

			require.NoError(t, err)
			assert.Equal(t, []time.Duration{tc.want}, rec.delays())
		})
	}
}

func TestNotaryClientStopsRetryingWhenTheContextEnds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	rec := &sleepRecorder{err: context.Canceled}

	_, err := retryClient(srv, rec).Leaves(context.Background(), "root-1")

	require.Error(t, err)
	assert.True(t, errors.Is(err, context.Canceled), "the wait's cancellation is reported: %v", err)
	assert.EqualValues(t, 1, atomic.LoadInt32(&calls), "no further request once the wait was interrupted")
}

func TestNotaryClientDoesNotWaitWhenTheFirstAttemptSucceeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, oneLeaf)
	}))
	defer srv.Close()
	rec := &sleepRecorder{}

	_, err := retryClient(srv, rec).Leaves(context.Background(), "root-1")

	require.NoError(t, err)
	assert.Empty(t, rec.delays())
}

func TestNotaryClientRealWaitHonoursTheContext(t *testing.T) {
	c := &NotaryClient{} // no injected sleep: the real timer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	err := c.wait(ctx, time.Minute)

	assert.True(t, errors.Is(err, context.Canceled))
	assert.Less(t, time.Since(start), 5*time.Second, "a cancelled context does not sit out the wait")
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	date := func(d time.Duration) string { return now.Add(d).Format(http.TimeFormat) }
	for _, tc := range []struct {
		in     string
		want   time.Duration
		wantOK bool
	}{
		{"", 0, false},
		{"0", 0, true},
		{"3", 3 * time.Second, true},
		{" 3", 0, false}, // not a bare integer, not a date
		{"-1", 0, false},
		{"abc", 0, false},
		{"1.5", 0, false},
		{"30", 30 * time.Second, true},
		{"31", notaryMaxRetryDelay, true},
		{"99999999999999999999", 0, false}, // overflows int64: unusable, not a huge wait
		{date(10 * time.Second), 10 * time.Second, true},
		{date(-time.Hour), 0, true},
		{date(24 * time.Hour), notaryMaxRetryDelay, true},
		{strings.Repeat("9", 5), notaryMaxRetryDelay, true},
	} {
		got, ok := parseRetryAfter(tc.in, now)
		assert.Equal(t, tc.wantOK, ok, "ok for %q", tc.in)
		assert.Equal(t, tc.want, got, "delay for %q", tc.in)
	}
}
