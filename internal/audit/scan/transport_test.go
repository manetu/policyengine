//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransportWithCAKeepsDefaultTransportBehavior(t *testing.T) {
	pool := x509.NewCertPool()
	tr := transportWithCA(pool, nil)
	def := http.DefaultTransport.(*http.Transport)
	require.NotNil(t, tr.Proxy, "ProxyFromEnvironment must be preserved")
	assert.Equal(t, def.TLSHandshakeTimeout, tr.TLSHandshakeTimeout)
	assert.Equal(t, def.IdleConnTimeout, tr.IdleConnTimeout)
	assert.Same(t, pool, tr.TLSClientConfig.RootCAs)
	assert.NotSame(t, def, tr)
}

func TestNewS3ClientPlainHTTPPolicy(t *testing.T) {
	base := S3Config{Bucket: "b", AccessKeyID: "k", SecretAccessKey: "s", Region: "us-east-1"}

	cfg := base
	cfg.Endpoint = "http://minio.internal:9000"
	_, err := NewS3Client(cfg)
	if err == nil || !strings.Contains(err.Error(), "--s3-allow-insecure") {
		t.Fatalf("http endpoint without flag: want error naming --s3-allow-insecure, got %v", err)
	}

	cfg.AllowInsecure = true
	if _, err := NewS3Client(cfg); err != nil {
		t.Fatalf("http endpoint with flag: %v", err)
	}

	cfg = base
	cfg.Endpoint = "https://minio.internal:9000"
	if _, err := NewS3Client(cfg); err != nil {
		t.Fatalf("https endpoint: %v", err)
	}

	if _, err := NewS3Client(base); err != nil {
		t.Fatalf("default AWS endpoint: %v", err)
	}
}

// redirectTarget records whether it was ever contacted and what it saw.
func redirectTarget(t *testing.T) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var hits atomic.Int32
	var seen atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		seen.Store(r.Header.Get("Authorization"))
		w.WriteHeader(200)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, &seen
}

func redirector(t *testing.T, code int, to string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, to, code)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestNotaryClientDoesNotFollowRedirects(t *testing.T) {
	for _, code := range []int{301, 307, 308} {
		target, hits, _ := redirectTarget(t)
		src := redirector(t, code, target.URL+"/api/v1/notary/leaves")
		// Caller-supplied client with no CheckRedirect must still be safe.
		c := &NotaryClient{BaseURL: src.URL, HTTPClient: &http.Client{}, AuthHeader: "Bearer secret"}
		if _, err := c.Leaves(context.Background(), "r1"); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("code %d: Leaves err = %v, want redirect error", code, err)
		}
		if _, err := c.RecordExistence(context.Background(), []string{"a"}, false); err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("code %d: RecordExistence err = %v, want redirect error", code, err)
		}
		if hits.Load() != 0 {
			t.Fatalf("code %d: redirect target was contacted %d times", code, hits.Load())
		}
	}
}

func TestImmudbClientDoesNotFollowRedirects(t *testing.T) {
	for _, code := range []int{301, 307, 308} {
		target, hits, _ := redirectTarget(t)
		src := redirector(t, code, target.URL+"/api/login")
		c := &ImmudbClient{BaseURL: src.URL, Database: "d", Username: "u", Password: "pw", HTTPClient: &http.Client{}}
		_, err := c.doLogin(context.Background())
		if err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("code %d: doLogin err = %v, want redirect error", code, err)
		}
		if hits.Load() != 0 {
			t.Fatalf("code %d: login body re-sent to redirect target", code)
		}
	}
}

func TestNewHTTPClientRefusesRedirects(t *testing.T) {
	if newHTTPClient(0).CheckRedirect == nil {
		t.Fatal("newHTTPClient must set CheckRedirect (used for the S3 client)")
	}
}

func TestS3ClientDoesNotFollowRedirects(t *testing.T) {
	for _, code := range []int{301, 307, 308} {
		target, hits, _ := redirectTarget(t)
		src := redirector(t, code, target.URL+"/")
		c, err := NewS3Client(S3Config{
			Bucket: "b", Endpoint: src.URL, AccessKeyID: "k", SecretAccessKey: "test-secret-key-0123456789", PathStyleAccess: true, AllowInsecure: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.AnchorHead(context.Background(), 0); err == nil {
			t.Fatalf("code %d: expected an error", code)
		}
		if hits.Load() != 0 {
			t.Fatalf("code %d: S3 request followed redirect (signed headers leaked)", code)
		}
	}
}

// An endpoint without a usable scheme (for example host:port) is refused rather
// than handed to the SDK, and a malformed one is reported without echoing it,
// since it may carry credentials.
func TestNewS3ClientRefusesUnusableEndpoints(t *testing.T) {
	base := S3Config{Bucket: "b", AccessKeyID: "k", SecretAccessKey: "s", Region: "us-east-1", AllowInsecure: true}

	cfg := base
	cfg.Endpoint = "minio.internal:9000"
	_, err := NewS3Client(cfg)
	if err == nil || !strings.Contains(err.Error(), "must be an https://") {
		t.Fatalf("scheme-less endpoint: want an https error, got %v", err)
	}

	cfg.Endpoint = "https://user:s3cret@host:bad port/"
	_, err = NewS3Client(cfg)
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("malformed endpoint: want an error that does not echo the URL, got %v", err)
	}
}
