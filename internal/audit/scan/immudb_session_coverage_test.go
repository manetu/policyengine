//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImmudbTierAndProofFailureError(t *testing.T) {
	assert.Equal(t, "immudb:cryptographic-tamper-evidence", (&ImmudbClient{}).Tier())

	err := newProofFailure("root %q is %s", "r1", "bad")
	var pf *proofFailure
	require.True(t, errors.As(err, &pf))
	assert.Equal(t, `root "r1" is bad`, err.Error())
}

func TestImmudbLoginFailures(t *testing.T) {
	ctx := context.Background()
	login := func(res *scripted) func(string, string, []byte, int) *scripted {
		return func(path, _ string, _ []byte, _ int) *scripted {
			if path == "/api/login" {
				return res
			}
			return nil
		}
	}
	use := func(res *scripted) func(string, string, []byte, int) *scripted {
		return func(path, _ string, _ []byte, _ int) *scripted {
			if strings.HasPrefix(path, "/api/db/use/") {
				return res
			}
			return nil
		}
	}
	cases := []struct {
		name string
		db   string
		fn   func(string, string, []byte, int) *scripted
		want string
	}{
		{"login transport error", "", login(&scripted{err: errors.New("boom")}), "login request failed"},
		{"login non-200", "", login(&scripted{code: 500, body: "x"}), "login failed: status 500"},
		{"login bad json", "", login(&scripted{code: 200, body: "{"}), "login response decode failed"},
		{"use transport error", "other", use(&scripted{err: errors.New("boom")}), "use-database request failed"},
		{"use non-200", "other", use(&scripted{code: 500, body: "x"}), "use-database failed: status 500"},
		{"use bad json", "other", use(&scripted{code: 200, body: "{"}), "use-database response decode failed"},
		{"use redirect", "other", use(&scripted{code: 302, header: http.Header{"Location": {"http://elsewhere"}}}), "refusing to follow HTTP redirect"},
		{"use body read error", "other", use(&scripted{code: 200, readErr: true}), "use-database request failed"},
		{"login redirect", "", login(&scripted{code: 302, header: http.Header{"Location": {"http://elsewhere"}}}), "refusing to follow HTTP redirect"},
		{"login body read error", "", login(&scripted{code: 200, readErr: true}), "login request failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := scriptedClient(tc.fn)
			c.Database = tc.db
			_, err := c.AnchorHead(ctx, 0)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestImmudbLoginUsesRescopedToken(t *testing.T) {
	c := scriptedClient(func(path, _ string, _ []byte, _ int) *scripted {
		switch {
		case strings.HasPrefix(path, "/api/db/use/"):
			return &scripted{code: 200, body: `{"token":"scoped"}`}
		case path == "/api/db/verifiable/get":
			return &scripted{code: 404, body: `{}`}
		}
		return nil
	})
	c.Database = "auditdb"
	head, err := c.AnchorHead(context.Background(), 0)
	require.NoError(t, err)
	assert.Nil(t, head)
	assert.Equal(t, "scoped", c.token)
}

func TestImmudbPostRequestBuildFailure(t *testing.T) {
	c := scriptedClient(nil)
	c.BaseURL = "http://bad\x7fhost"
	_, err := c.AnchorHead(context.Background(), 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "login request failed")
}

func TestImmudbPostRedirectAndBodyReadError(t *testing.T) {
	ctx := context.Background()
	c := scriptedClient(failGet("partition-0-latest", &scripted{code: 307, header: http.Header{"Location": {"http://x"}}}))
	_, err := c.AnchorHead(ctx, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to follow HTTP redirect")

	c = scriptedClient(failGet("partition-0-latest", &scripted{code: 200, readErr: true}))
	_, err = c.AnchorHead(ctx, 0)
	require.Error(t, err)
}

func TestImmudbCallWithRefreshFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("transport error on the call", func(t *testing.T) {
		c := scriptedClient(failGet("partition-0-latest", &scripted{err: errors.New("boom")}))
		_, err := c.AnchorHead(ctx, 0)
		require.Error(t, err)
	})

	t.Run("re-login after a rejected token fails", func(t *testing.T) {
		logins := 0
		c := scriptedClient(func(path, _ string, _ []byte, _ int) *scripted {
			switch path {
			case "/api/login":
				logins++
				if logins > 1 {
					return &scripted{code: 500}
				}
			case "/api/db/verifiable/get":
				return &scripted{code: 401, body: `{}`}
			}
			return nil
		})
		_, err := c.AnchorHead(ctx, 0)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "login failed: status 500")
	})

	t.Run("expired 403 token is refreshed once", func(t *testing.T) {
		c := scriptedClient(func(path, _ string, _ []byte, n int) *scripted {
			if path == "/api/db/verifiable/get" {
				if n == 1 {
					return &scripted{code: 403, body: `{"message":"token has expired: x"}`}
				}
				return &scripted{code: 404, body: `{}`}
			}
			return nil
		})
		head, err := c.AnchorHead(ctx, 0)
		require.NoError(t, err)
		assert.Nil(t, head)
	})

	t.Run("a 403 that is not an expiry is not retried", func(t *testing.T) {
		assert.False(t, tokenRejected(httpResult{status: 403, body: []byte(`not json`)}))
		assert.False(t, tokenRejected(httpResult{status: 403, body: []byte(`{"message":"denied"}`)}))
		assert.False(t, tokenRejected(httpResult{status: 500}))
	})
}

func TestImmudbVerifiableGetFailures(t *testing.T) {
	ctx := context.Background()
	c := scriptedClient(failGet("partition-0-latest", &scripted{code: 500, body: "oops"}))
	_, err := c.AnchorHead(ctx, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "status 500")

	c = scriptedClient(failGet("partition-0-latest", &scripted{code: 200, body: "{"}))
	_, err = c.AnchorHead(ctx, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "response decode failed")

	// An undecodable stored head value is a typed, non-fatal malformed-head error.
	c = scriptedClient(failGet("partition-0-latest", &scripted{code: 200, body: `{"entry":{"value":"!!!"}}`}))
	_, err = c.AnchorHead(ctx, 0)
	var mh *MalformedHeadError
	require.ErrorAs(t, err, &mh)
}

func TestSafeBodyTruncates(t *testing.T) {
	got := safeBody([]byte(strings.Repeat("a", 300) + "\x1b[31m"))
	assert.True(t, strings.HasSuffix(got, "...(truncated)"))
	assert.NotContains(t, safeBody([]byte("a\x1b[31m")), "\x1b")
}

func TestNewImmudbClientTLSAndRefusals(t *testing.T) {
	_, err := NewImmudbClient(ImmudbConfig{Host: "h", Port: 1})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to create an immudb client over plain HTTP")

	_, err = NewImmudbClient(ImmudbConfig{Host: "h", Port: 1, CACertPath: filepath.Join(t.TempDir(), "missing.pem")})
	require.Error(t, err)

	bad := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("not pem"), 0o600))
	_, err = NewImmudbClient(ImmudbConfig{Host: "h", Port: 1, CACertPath: bad})
	require.Error(t, err)

	// A valid CA bundle selects https and pins the transport.
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	good := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600))
	c, err := NewImmudbClient(ImmudbConfig{Host: "immudb.internal", Port: 3322, CACertPath: good, TLSGroups: []tls.CurveID{tls.CurveP256}})
	require.NoError(t, err)
	assert.Equal(t, "https://immudb.internal:3322", c.BaseURL)

	c, err = NewImmudbClient(ImmudbConfig{Host: "[::1]", Port: 8443, AllowInsecure: true, Database: "db"})
	require.NoError(t, err)
	assert.Equal(t, "http://[::1]:8443", c.BaseURL)
	assert.Equal(t, "db", c.Database)
}
