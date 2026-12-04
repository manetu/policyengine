//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// This file is part of the immudb anchor client: the login session, the HTTP
// plumbing shared by every request, and the verifiable-get read.

// --- session management ---

func (c *ImmudbClient) doLogin(ctx context.Context) (string, error) {
	body, _ := json.Marshal(map[string]string{
		"user":     base64.StdEncoding.EncodeToString([]byte(c.Username)),
		"password": base64.StdEncoding.EncodeToString([]byte(c.Password)),
	})
	resp, err := c.post(ctx, "", joinURL(c.BaseURL, "/api/login"), body)
	if err != nil {
		return "", fmt.Errorf("immudb: login request failed: %w", err)
	}
	if resp.status != 200 {
		return "", fmt.Errorf("immudb: login failed: status %d", resp.status)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(resp.body, &out); err != nil {
		return "", fmt.Errorf("immudb: login response decode failed: %w", err)
	}
	token := out.Token
	// The login token is already scoped to immudb's default database, so only
	// another database needs the extra "use" call to re-scope it.
	if c.Database != "" && c.Database != "defaultdb" {
		useResp, err := c.getWithAuth(ctx, joinURL(c.BaseURL, "/api/db/use/"+url.PathEscape(c.Database)), token)
		if err != nil {
			return "", fmt.Errorf("immudb: use-database request failed: %w", err)
		}
		if useResp.status != 200 {
			return "", fmt.Errorf("immudb: use-database failed: status %d", useResp.status)
		}
		var useOut struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(useResp.body, &useOut); err != nil {
			return "", fmt.Errorf("immudb: use-database response decode failed: %w", err)
		}
		token = useOut.Token
	}
	return token, nil
}

func (c *ImmudbClient) currentToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" {
		return c.token, nil
	}
	tok, err := c.doLogin(ctx)
	if err != nil {
		return "", err
	}
	c.token = tok
	return tok, nil
}

// resetToken forgets stale, but only if it is still the cached token: a
// concurrent caller may already have replaced it, and discarding that fresh one
// would force every other caller to log in again.
func (c *ImmudbClient) resetToken(stale string) {
	c.mu.Lock()
	if c.token == stale {
		c.token = ""
	}
	c.mu.Unlock()
}

type httpResult struct {
	status int
	body   []byte
}

func (c *ImmudbClient) post(ctx context.Context, token, url string, body []byte) (httpResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return httpResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return httpResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if rerr := redirectError("immudb: request", resp); rerr != nil {
		return httpResult{}, rerr
	}
	b, err := readAllLimited(resp.Body, maxBodyBytes)
	if err != nil {
		return httpResult{}, err
	}
	return httpResult{status: resp.StatusCode, body: b}, nil
}

func (c *ImmudbClient) getWithAuth(ctx context.Context, url, token string) (httpResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return httpResult{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return httpResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if rerr := redirectError("immudb: request", resp); rerr != nil {
		return httpResult{}, rerr
	}
	b, err := readAllLimited(resp.Body, maxBodyBytes)
	if err != nil {
		return httpResult{}, err
	}
	return httpResult{status: resp.StatusCode, body: b}, nil
}

// tokenRejected reports whether resp says the session token is no longer
// valid, so a fresh login can fix it: HTTP 401, or the 403 that immudb returns
// for an expired token ("token has expired: ..."). Any other 403 is a
// permission failure that a new login would not cure.
func tokenRejected(resp httpResult) bool {
	switch resp.status {
	case http.StatusUnauthorized:
		return true
	case http.StatusForbidden:
		var e struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		if json.Unmarshal(resp.body, &e) != nil {
			return false
		}
		return isTokenExpiredMessage(e.Message) || isTokenExpiredMessage(e.Error)
	default:
		return false
	}
}

func isTokenExpiredMessage(s string) bool {
	return strings.Contains(strings.ToLower(s), "token has expired")
}

// callWithRefresh posts body with the cached token; if the token is rejected
// (see tokenRejected) it logs in again and repeats the call once, so a scan can
// outlive the server's token lifetime.
func (c *ImmudbClient) callWithRefresh(ctx context.Context, url string, body []byte) (httpResult, error) {
	tok, err := c.currentToken(ctx)
	if err != nil {
		return httpResult{}, err
	}
	resp, err := c.post(ctx, tok, url, body)
	if err != nil {
		return httpResult{}, err
	}
	if tokenRejected(resp) {
		c.resetToken(tok)
		tok, err = c.currentToken(ctx)
		if err != nil {
			return httpResult{}, err
		}
		return c.post(ctx, tok, url, body)
	}
	return resp, nil
}

// keyNotFound reports whether resp is immudb's missing-key answer. immudb
// reports a missing key from verifiable/get as a non-200 status with a "key not
// found" message; HTTP 404 is accepted as well. Any other failure is an error,
// not a missing key. Note that a 404 from anything in front of immudb (a
// misrouted proxy, a wrong base path) therefore reads as "key absent" and
// surfaces as findings rather than as a connection error, so point
// --immudb-host at immudb itself.
func keyNotFound(resp httpResult) bool {
	if resp.status == 404 {
		return true
	}
	if resp.status == 200 {
		return false
	}
	// Match only the structured error message, not an arbitrary substring of
	// the body.
	var e struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(resp.body, &e) != nil {
		return false
	}
	return isKeyNotFoundMessage(e.Message) || isKeyNotFoundMessage(e.Error)
}

// isKeyNotFoundMessage reports whether s is immudb's key-not-found message: the
// bare "key not found", or a wrapped form ending in ": key not found" (immudb's
// storage layer answers "tbtree: key not found"). A message that merely contains
// the phrase elsewhere does not match.
func isKeyNotFoundMessage(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "key not found" || strings.HasSuffix(s, ": key not found")
}

// safeBody renders a server-supplied response body for inclusion in an error
// the CLI prints: truncated and escaped so it cannot inject terminal control
// sequences or flood the output.
func safeBody(b []byte) string {
	const maxLen = 256
	suffix := ""
	if len(b) > maxLen {
		b = b[:maxLen]
		suffix = "...(truncated)"
	}
	q := strconv.QuoteToASCII(string(b))
	return q[1:len(q)-1] + suffix
}

// --- verifiable/get ---

type immudbTxHeader struct {
	ID       json.Number     `json:"id"`
	PrevAlh  string          `json:"prevAlh"`
	TS       json.Number     `json:"ts"`
	Version  json.Number     `json:"version"`
	Nentries json.Number     `json:"nentries"`
	EH       string          `json:"eH"`
	BlTxID   json.Number     `json:"blTxId"`
	BlRoot   string          `json:"blRoot"`
	Metadata json.RawMessage `json:"metadata"`
}

func headerLong(n json.Number) int64 {
	if n == "" {
		return 0
	}
	v, _ := n.Int64()
	return v
}

type verifiableGetResponse struct {
	Entry struct {
		Value string      `json:"value"`
		Tx    json.Number `json:"tx"`
	} `json:"entry"`
	VerifiableTx struct {
		Tx struct {
			Header immudbTxHeader `json:"header"`
		} `json:"tx"`
		Signature struct {
			PublicKey string `json:"publicKey"`
			Signature string `json:"signature"`
		} `json:"signature"`
	} `json:"verifiableTx"`
	InclusionProof struct {
		Terms []string `json:"terms"`
	} `json:"inclusionProof"`
}

func (c *ImmudbClient) verifiableGet(ctx context.Context, key string) (*verifiableGetResponse, error) {
	reqBody, _ := json.Marshal(map[string]interface{}{
		"keyRequest":   map[string]string{"key": base64.StdEncoding.EncodeToString([]byte(key))},
		"proveSinceTx": "0",
	})
	resp, err := c.callWithRefresh(ctx, joinURL(c.BaseURL, "/api/db/verifiable/get"), reqBody)
	if err != nil {
		return nil, err
	}
	if keyNotFound(resp) {
		return nil, nil
	}
	if resp.status != 200 {
		return nil, fmt.Errorf("immudb: verifiable/get failed for key %q: status %d: %s", key, resp.status, safeBody(resp.body))
	}
	var out verifiableGetResponse
	if err := json.Unmarshal(resp.body, &out); err != nil {
		return nil, fmt.Errorf("immudb: verifiable/get response decode failed: %w", err)
	}
	return &out, nil
}
