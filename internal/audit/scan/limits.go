//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultHTTPTimeout bounds a whole request including body read. It is
	// generous because large leaf sets stream.
	DefaultHTTPTimeout = 5 * time.Minute

	// maxBodyBytes caps any fully-buffered immudb JSON response body.
	maxBodyBytes int64 = 64 << 20

	// maxAnchorObjectBytes caps one S3 root or head object: a signed envelope
	// is a few KB (an ML-DSA-87 signature alone is about 4.6 KB), and these
	// bodies are buffered outside the --max-memory budget.
	maxAnchorObjectBytes int64 = 1 << 20

	// maxLeafRows is the most leaves the notary proxy will serve for one root
	// (10,000; it returns an error rather than truncating). The notary also
	// refuses to seal a batch larger than this.
	maxLeafRows = 10000

	// existenceRowSlack is headroom above len(ids) for record-existence rows,
	// so a few unrequested/duplicate rows still reach the scan's reconciliation
	// (which reports them as findings) instead of aborting as an oversized
	// response. The cap remains a memory/DoS guard.
	existenceRowSlack = 16

	// MaxRecordExistenceBatchSize is the most ids the notary proxy accepts in
	// one record-existence request (spec "Notary proxy API").
	MaxRecordExistenceBatchSize = 1000

	// maxRecordIDBytes caps a record id read from a notary response. Ids come
	// from the system being audited and end up in findings, notes and the
	// checkpoint, none of which is budgeted, so an oversized one is rejected
	// at the door. Real ids are a few dozen bytes.
	maxRecordIDBytes = 512

	// maxLeafLineBytes caps one /leaves NDJSON line (a real row is ~200 bytes);
	// maxLeavesBodyBytes caps the whole /leaves body.
	maxLeafLineBytes         = 1 << 20
	maxLeavesBodyBytes int64 = 64 << 20
	// maxExistenceLineBytes caps one record-existence line: above the base64
	// of a maxRecordPBBytes-sized gzip stream, so an implausible record is
	// reported as a finding rather than aborting; longer lines are drained and
	// reported as oversized. maxExistenceBodyBytes caps the whole response.
	maxExistenceLineBytes       = 24 << 20
	maxExistenceBodyBytes int64 = 512 << 20

	// maxRecordPBBytes caps the DECOMPRESSED size of a record's stored bytes.
	// The value is attacker-controlled (anyone with write access to the record
	// store), so a gzip bomb must be reported as a finding rather than exhaust
	// memory. Far above any real AccessRecord.
	maxRecordPBBytes int64 = 16 << 20
)

// DefaultMaxMemoryBytes is the memory budget for response data held while the
// notary's replies are in flight, when Config.MaxMemoryBytes is unset. Honest
// responses are a small fraction of it: it exists so that a hostile or broken
// notary proxy cannot make the scan allocate without bound.
const DefaultMaxMemoryBytes int64 = 4 << 30

const (
	// minLeavesBodyBytes and minExistenceBodyBytes floor the budget-derived
	// caps. They sit well above an honest response (a /leaves body is at most
	// maxLeafRows rows of a couple hundred bytes; a record-existence chunk is
	// batch-size rows of a few KB), so a small budget or a very high
	// concurrency tightens the caps without making a healthy scan fail. When
	// the floors bind, worst-case memory exceeds the budget; lower
	// --concurrency or --root-concurrency to restore it.
	minLeavesBodyBytes    int64 = 8 << 20
	minExistenceBodyBytes int64 = 4 << 20
)

// memoryLimits are the per-response body caps derived from the memory budget.
// The zero value means "unplanned": the default ceilings (maxLeavesBodyBytes,
// maxExistenceBodyBytes) apply.
type memoryLimits struct {
	leavesBody    int64
	existenceBody int64
	// chainWalkSteps caps one partition's immudb chain-walk fallback (see
	// immudbChainWalkCap); zero means the immudbMaxChainWalkSteps ceiling.
	chainWalkSteps int
}

// chainWalkStepBytes is the approximate memory one chain-walk step holds: its
// id in the visited set and in the gap list.
const chainWalkStepBytes = 100

// chainWalkStepsFor derives the per-partition chain-walk step cap from the
// memory budget shared by concurrency partitions, clamped to
// [1, immudbMaxChainWalkSteps].
func chainWalkStepsFor(budget int64, concurrency int) int {
	if budget <= 0 {
		budget = DefaultMaxMemoryBytes
	}
	if concurrency < 1 {
		concurrency = 1
	}
	n := budget / int64(concurrency) / chainWalkStepBytes
	if n < 1 {
		return 1
	}
	if n > int64(immudbMaxChainWalkSteps) {
		return immudbMaxChainWalkSteps
	}
	return int(n)
}

func (l memoryLimits) leaves() int64 {
	if l.leavesBody <= 0 {
		return maxLeavesBodyBytes
	}
	return l.leavesBody
}

func (l memoryLimits) existence() int64 {
	if l.existenceBody <= 0 {
		return maxExistenceBodyBytes
	}
	return l.existenceBody
}

// planMemory splits budget into per-response body caps. Every root in flight
// holds one /leaves body, and up to existenceChunkBuffer+2 record-existence
// chunks (those buffered, the one waiting to be queued, the one being
// verified); with concurrency partitions each prefetching rootConcurrency+1
// roots, the worst case is a fixed number of bodies, so each gets a fixed
// share. The split is static on purpose: a shared pool that blocks fetches
// could deadlock (later roots holding the budget the oldest root needs), and
// caps that depend only on configuration make a cap hit a clear, repeatable
// error. Exceeding a cap is an error (exit 3), never a finding, so a verdict
// cannot depend on these settings. Half the budget goes to each kind.
func planMemory(budget int64, concurrency, rootConcurrency int) memoryLimits {
	if budget <= 0 {
		budget = DefaultMaxMemoryBytes
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if rootConcurrency < 1 {
		rootConcurrency = DefaultRootConcurrency
	}
	roots := int64(concurrency) * int64(rootConcurrency+1)
	clamp := func(v, lo, hi int64) int64 {
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	half := budget / 2
	return memoryLimits{
		leavesBody:    clamp(half/roots, minLeavesBodyBytes, maxLeavesBodyBytes),
		existenceBody: clamp(half/(roots*int64(existenceChunkBuffer+2)), minExistenceBodyBytes, maxExistenceBodyBytes),

		chainWalkSteps: chainWalkStepsFor(budget, concurrency),
	}
}

// memoryHint explains a response-size error that came from a budget-derived
// cap, with the knobs that change it.
func memoryHint(err error, what string, limit int64) error {
	if !errors.Is(err, errBodyTooLarge) {
		return err
	}
	return fmt.Errorf("%w (the %s cap is %d bytes, derived from --max-memory shared across concurrent partitions and prefetched roots: raise --max-memory, or lower --concurrency, --root-concurrency or --record-existence-batch-size)", err, what, limit)
}

// readAllLimited reads r fully, failing with a clear error if it exceeds max bytes.
func readAllLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("scan: response too large (exceeds %d bytes)", max)
	}
	return b, nil
}

func newHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	return &http.Client{Timeout: timeout, CheckRedirect: refuseRedirect}
}

// refuseRedirect makes a client hand back a 3xx response instead of following
// it, so credentials (Authorization header, immudb login body) are never
// re-sent to a redirect target.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// noRedirects returns c (or defaultHTTPClient when nil) guaranteed not to follow
// redirects: a copy of c that refuses them, whatever CheckRedirect c carries.
func noRedirects(c *http.Client) *http.Client {
	if c == nil {
		return defaultHTTPClient
	}
	cp := *c
	cp.CheckRedirect = refuseRedirect
	return &cp
}

// redirectError reports a clear error when resp is a 3xx redirect, else nil.
func redirectError(what string, resp *http.Response) error {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%s: refusing to follow HTTP redirect (status %d to %q); configure the final endpoint URL directly",
			what, resp.StatusCode, resp.Header.Get("Location"))
	}
	return nil
}

var defaultHTTPClient = newHTTPClient(0)

// joinURL appends path (which may carry a "?query" suffix, left untouched) to
// base via url.JoinPath, so a base ending in "/" or carrying a path prefix
// never yields "//api". Path elements must already be escaped.
func joinURL(base, path string) string {
	p, q, hasQ := strings.Cut(path, "?")
	u, err := url.JoinPath(base, p)
	if err != nil {
		u = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(p, "/")
	}
	if hasQ {
		u += "?" + q
	}
	return u
}
