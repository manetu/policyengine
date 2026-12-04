//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewNotaryClient_RefusesPlainHTTPUnlessAllowed(t *testing.T) {
	t.Parallel()
	_, err := NewNotaryClient(NotaryConfig{BaseURL: "http://x", AuthHeader: "Bearer t"})
	require.ErrorContains(t, err, "plain HTTP")
	c, err := NewNotaryClient(NotaryConfig{BaseURL: "http://x", AllowInsecure: true})
	require.NoError(t, err)
	require.Equal(t, "http://x", c.BaseURL)
	_, err = NewNotaryClient(NotaryConfig{BaseURL: "ftp://x", AllowInsecure: true})
	require.Error(t, err)
	// A URL scheme is case-insensitive, as it is for the S3 endpoint.
	_, err = NewNotaryClient(NotaryConfig{BaseURL: "HTTP://x"})
	require.ErrorContains(t, err, "plain HTTP")
	_, err = NewNotaryClient(NotaryConfig{BaseURL: "HTTPS://x"})
	require.NoError(t, err)
}

func TestNewNotaryClient_CustomCAAcceptedByTLSServer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))

	// Without the CA the server's cert is untrusted.
	plain, err := NewNotaryClient(NotaryConfig{BaseURL: srv.URL})
	require.NoError(t, err)
	req, _ := plain.newRequest(context.Background(), http.MethodGet, "/", nil)
	_, err = plain.httpClient().Do(req)
	require.Error(t, err)

	c, err := NewNotaryClient(NotaryConfig{BaseURL: srv.URL, CACertPath: caPath})
	require.NoError(t, err)
	req, _ = c.newRequest(context.Background(), http.MethodGet, "/", nil)
	resp, err := c.httpClient().Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func TestNewNotaryClient_BadCAPath(t *testing.T) {
	t.Parallel()
	_, err := NewNotaryClient(NotaryConfig{BaseURL: "https://x", CACertPath: "/nonexistent.pem"})
	require.ErrorContains(t, err, "--notary-ca-cert")
	bad := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("junk"), 0o600))
	_, err = NewNotaryClient(NotaryConfig{BaseURL: "https://x", CACertPath: bad})
	require.ErrorContains(t, err, "valid PEM")
}

func TestNewNotaryClient_MalformedURLIsNotEchoed(t *testing.T) {
	t.Parallel()
	_, err := NewNotaryClient(NotaryConfig{BaseURL: "https://user:s3cret@host:bad port/"})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "s3cret")
}
