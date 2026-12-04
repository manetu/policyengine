//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// NotaryClient is an HTTP client for the notary proxy's read-only NDJSON
// completeness endpoints (hosted by the deployment; see spec
// "Notary proxy API"): GET /api/v1/notary/leaves and POST
// /api/v1/notary/record-existence. Every field either endpoint returns is
// hash- or signature-checked downstream by the scan algorithm, so routing
// through the service costs no trust -- a compromised service can only omit
// rows. (With Config.SkipContent the stored record bytes are not hashed, and
// a "found" row is believed as reported.) Omission from /leaves is caught by the
// batch-density recompute; omission from record-existence (including a
// body truncated mid-stream, which still returns HTTP 200) is caught by the
// scan reconciling returned rows against the requested ids.
type NotaryClient struct {
	BaseURL    string // e.g. "https://notary.example.internal"
	HTTPClient *http.Client
	// AuthHeader, when non-empty, is set verbatim on every request (e.g.
	// "Bearer <token>" or "Basic <creds>"): the deployment's ordinary API
	// authentication, which these routes require like every other route.
	AuthHeader string
}

func (c *NotaryClient) httpClient() *http.Client {
	return noRedirects(c.HTTPClient)
}

func (c *NotaryClient) newRequest(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	var r *http.Request
	var err error
	if body != nil {
		r, err = http.NewRequestWithContext(ctx, method, joinURL(c.BaseURL, path), bytes.NewReader(body))
	} else {
		r, err = http.NewRequestWithContext(ctx, method, joinURL(c.BaseURL, path), nil)
	}
	if err != nil {
		return nil, err
	}
	if c.AuthHeader != "" {
		r.Header.Set("Authorization", c.AuthHeader)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r, nil
}

// ndjsonLimits bounds one NDJSON response's memory.
type ndjsonLimits struct {
	maxRows      int   // 0 = unlimited
	maxLineBytes int   // a longer line is "oversized" (see readNDJSON)
	maxBodyBytes int64 // total bytes read across the whole body
}

// oversizePrefixBytes is how much of an oversized line is kept so the caller
// can still recover the row's id for a finding.
const oversizePrefixBytes = 64 * 1024

// readNDJSON streams resp's body line by line, decoding each into a fresh
// map[string]interface{} (json.Number for numerics), and calls onRow for
// each. Never buffers the whole response in memory: a line longer than
// lim.maxLineBytes is drained without being retained and handed to onOversize
// (first oversizePrefixBytes only) -- or, when onOversize is nil, aborts the
// read. Total bytes read are capped by lim.maxBodyBytes.
func readNDJSON(body *http.Response, lim ndjsonLimits, onRow func(map[string]interface{}) error, onOversize func(prefix []byte) error) error {
	defer func() { _ = body.Body.Close() }()
	r := bufio.NewReaderSize(body.Body, 64*1024)
	var (
		rows  int
		total int64
		line  []byte
		over  bool
	)
	for {
		chunk, err := r.ReadSlice('\n')
		total += int64(len(chunk))
		if lim.maxBodyBytes > 0 && total > lim.maxBodyBytes {
			return fmt.Errorf("notary-client: response too large: more than %d bytes: %w", lim.maxBodyBytes, errBodyTooLarge)
		}
		if !over {
			if len(line)+len(chunk) > lim.maxLineBytes {
				if onOversize == nil {
					return fmt.Errorf("notary-client: NDJSON line exceeds %d bytes", lim.maxLineBytes)
				}
				over = true
				keep := append(line, chunk...)
				if len(keep) > oversizePrefixBytes {
					keep = keep[:oversizePrefixBytes]
				}
				line = append([]byte(nil), keep...)
			} else {
				line = append(line, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		atEOF := errors.Is(err, io.EOF)
		if len(bytes.TrimSpace(line)) > 0 {
			rows++
			if lim.maxRows > 0 && rows > lim.maxRows {
				return fmt.Errorf("notary-client: response too large: more than %d rows", lim.maxRows)
			}
			if over {
				if cbErr := onOversize(line); cbErr != nil {
					return cbErr
				}
			} else {
				row, derr := decodeJSONMap(line)
				if derr != nil {
					return fmt.Errorf("notary-client: malformed NDJSON row: %w", derr)
				}
				if cbErr := onRow(row); cbErr != nil {
					return cbErr
				}
			}
		}
		line, over = line[:0], false
		if atEOF {
			return nil
		}
	}
}

// oversizedRowID best-effort extracts the "id" string value from the prefix of
// an oversized NDJSON line; "" when it is not found there.
func oversizedRowID(prefix []byte) string {
	const marker = `"id":"`
	i := bytes.Index(prefix, []byte(marker))
	if i < 0 {
		return ""
	}
	rest := prefix[i+len(marker):]
	j := bytes.IndexByte(rest, '"')
	if j < 0 || j > maxRecordIDBytes || bytes.IndexByte(rest[:j], '\\') >= 0 {
		return ""
	}
	return string(rest[:j])
}

// errBodyTooLarge marks a response that exceeded its body-size cap (as opposed
// to its row-count cap), so the scan can say how the cap is set.
var errBodyTooLarge = errors.New("response body too large")

// Leaves fetches the ordered leaf set sealed under rootID, via
// GET /api/v1/notary/leaves?root_id=<id> -- scan step 7's input.
func (c *NotaryClient) Leaves(ctx context.Context, rootID string) ([]LeafRow, error) {
	return c.leavesLimited(ctx, rootID, maxLeavesBodyBytes)
}

// leavesLimited is Leaves with an explicit cap on the response body.
func (c *NotaryClient) leavesLimited(ctx context.Context, rootID string, maxBody int64) ([]LeafRow, error) {
	path := "/api/v1/notary/leaves?root_id=" + url.QueryEscape(rootID)
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("notary-client: leaves request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		if rerr := redirectError("notary-client: leaves request", resp); rerr != nil {
			return nil, rerr
		}
		return nil, fmt.Errorf("notary-client: leaves request for root %q failed: status %d", rootID, resp.StatusCode)
	}
	var out []LeafRow
	err = readNDJSON(resp, ndjsonLimits{maxRows: maxLeafRows, maxLineBytes: maxLeafLineBytes, maxBodyBytes: maxBody}, func(row map[string]interface{}) error {
		id, okID := getString(row, "id")
		seq, okSeq := getInt64(row, "seq")
		leafIndex, okIdx := getInt64(row, "leaf_index")
		leafHashB64, okHash := getString(row, "leaf_hash_b64")
		if !okID || id == "" || !okSeq || !okIdx || !okHash {
			return fmt.Errorf("notary-client: malformed leaf row for root %q: id, seq, leaf_index and leaf_hash_b64 are all required", rootID)
		}
		if len(id) > maxRecordIDBytes {
			return fmt.Errorf("notary-client: leaf row for root %q has a %d-byte id, over the %d-byte limit", rootID, len(id), maxRecordIDBytes)
		}
		out = append(out, LeafRow{ID: id, Seq: seq, LeafIndex: leafIndex, LeafHashB64: leafHashB64})
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RecordExistence checks per-id presence in the notary's access-record store,
// via POST /api/v1/notary/record-existence -- scan step 8's input. The proxy
// caps a single request at 1,000 ids (spec "Notary proxy API"); callers with
// more ids must chunk. Found rows carry the record's stored bytes (record_pb_gz)
// unless skipContent is set, in which case the request asks the server to
// omit them (the scan's --skip-content).
func (c *NotaryClient) RecordExistence(ctx context.Context, ids []string, skipContent bool) ([]RecordExistenceRow, error) {
	return c.recordExistenceLimited(ctx, ids, skipContent, maxExistenceBodyBytes)
}

// recordExistenceLimited is RecordExistence with an explicit cap on the
// response body. The per-line cap is fixed, so whether a row is implausibly
// large does not depend on the budget. A body that exceeds the body cap,
// however, is an error rather than a finding, so a row larger than the
// budget-derived cap is reported that way; raising --max-memory raises the cap.
func (c *NotaryClient) recordExistenceLimited(ctx context.Context, ids []string, skipContent bool, maxBody int64) ([]RecordExistenceRow, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	payload := map[string]interface{}{"ids": ids}
	if skipContent {
		payload["skip_content"] = true
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/api/v1/notary/record-existence", body)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("notary-client: record-existence request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		if rerr := redirectError("notary-client: record-existence request", resp); rerr != nil {
			return nil, rerr
		}
		return nil, fmt.Errorf("notary-client: record-existence request failed: status %d", resp.StatusCode)
	}
	var out []RecordExistenceRow
	err = readNDJSON(resp, ndjsonLimits{maxRows: len(ids) + existenceRowSlack, maxLineBytes: maxExistenceLineBytes, maxBodyBytes: maxBody}, func(row map[string]interface{}) error {
		id, _ := getString(row, "id")
		if len(id) > maxRecordIDBytes {
			return fmt.Errorf("notary-client: record-existence row has a %d-byte id, over the %d-byte limit", len(id), maxRecordIDBytes)
		}
		found, _ := row["found"].(bool)
		r := RecordExistenceRow{ID: id, Found: found}
		if found {
			r.LeafHashB64, _ = getString(row, "leaf_hash_b64")
			r.RecordPBGzB64, _ = getString(row, "record_pb_gz")
		} else if v, ok := row["authorized_absent"]; ok && v != nil {
			if b, ok := v.(bool); ok {
				r.AuthorizedAbsent = &b
			}
		}
		out = append(out, r)
		return nil
	}, func(prefix []byte) error {
		// A line past maxExistenceLineBytes cannot be a plausible record; keep
		// the row (id only) so the scan reports a finding instead of aborting.
		out = append(out, RecordExistenceRow{ID: oversizedRowID(prefix), Found: true, Oversized: true})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
