//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
)

// scripted is one canned answer a scriptTransport gives in place of a server.
type scripted struct {
	code    int
	body    string
	header  http.Header
	err     error // a transport-level failure
	readErr bool  // the body fails mid-read
}

type erroringBody struct{}

func (erroringBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (erroringBody) Close() error             { return nil }

// scriptTransport is an http.RoundTripper that lets a test script, per request,
// what immudb answers. fn gets the URL path, the verifiable/get key (decoded;
// empty for other paths), the request body and the 1-based count of requests for
// that (path, key); a nil result falls through to next, or -- when next is nil --
// to a default login answer (and 404 for everything else).
type scriptTransport struct {
	next http.RoundTripper
	fn   func(path, key string, body []byte, n int) *scripted

	mu     sync.Mutex
	counts map[string]int
}

func (s *scriptTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		body = b
		req.Body = io.NopCloser(bytes.NewReader(b))
	}
	key := ""
	if req.URL.Path == "/api/db/verifiable/get" {
		var parsed struct {
			KeyRequest struct {
				Key string `json:"key"`
			} `json:"keyRequest"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			if raw, err := base64.StdEncoding.DecodeString(parsed.KeyRequest.Key); err == nil {
				key = string(raw)
			}
		}
	}
	s.mu.Lock()
	if s.counts == nil {
		s.counts = map[string]int{}
	}
	id := req.URL.Path + "|" + key
	s.counts[id]++
	n := s.counts[id]
	s.mu.Unlock()

	var res *scripted
	if s.fn != nil {
		res = s.fn(req.URL.Path, key, body, n)
	}
	if res == nil {
		if s.next != nil {
			return s.next.RoundTrip(req)
		}
		if req.URL.Path == "/api/login" {
			res = &scripted{code: 200, body: `{"token":"tok"}`}
		} else {
			res = &scripted{code: 404, body: `{}`}
		}
	}
	if res.err != nil {
		return nil, res.err
	}
	h := res.header
	if h == nil {
		h = http.Header{}
	}
	resp := &http.Response{
		StatusCode: res.code,
		Status:     http.StatusText(res.code),
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(res.body)),
		Request:    req,
	}
	if res.readErr {
		resp.Body = erroringBody{}
	}
	return resp, nil
}

// scriptedClient is an ImmudbClient wired to a scriptTransport with no server.
func scriptedClient(fn func(path, key string, body []byte, n int) *scripted) *ImmudbClient {
	return &ImmudbClient{
		BaseURL:    "http://immudb.test",
		HTTPClient: &http.Client{Transport: &scriptTransport{fn: fn}},
	}
}

// failGet makes verifiable/get of key (and only that key) fail in the transport.
func failGet(key string, res *scripted) func(path, key string, body []byte, n int) *scripted {
	return func(path, k string, _ []byte, _ int) *scripted {
		if path == "/api/db/verifiable/get" && k == key {
			return res
		}
		return nil
	}
}
