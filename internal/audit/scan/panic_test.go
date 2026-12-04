//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A panic in a scan worker goroutine must end the scan with an error. Left to
// the runtime it would exit the process with code 2, which the CLI reports as
// "findings": an internal crash read as tamper evidence.

// panickingAnchor crashes while enumerating a partition's roots.
type panickingAnchor struct{ *fakeAnchorClient }

func (panickingAnchor) EnumerateRootsInWindow(context.Context, int, int64, int64) (RootIterator, error) {
	panic("boom: enumerate")
}

// panicTransport crashes on any request whose path contains on, and otherwise
// passes the request through.
type panicTransport struct {
	next http.RoundTripper
	on   string
}

func (p panicTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.Contains(r.URL.Path, p.on) {
		panic("boom: " + p.on)
	}
	return p.next.RoundTrip(r)
}

func requireInternalError(t *testing.T, cfg Config, wantInDetail string) {
	t.Helper()
	var (
		res Result
		err error
	)
	require.NotPanics(t, func() { res, err = Scan(context.Background(), cfg) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "internal error")
	assert.Contains(t, err.Error(), "not a verification result")
	assert.Contains(t, err.Error(), wantInDetail)
	assert.Zero(t, res.FindingsTotal, "a crash is not a finding: %+v", res.Findings)
}

func TestScanPartitionWorkerPanicIsAnErrorNotAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	requireInternalError(t, tamperCfg(kp, panickingAnchor{anchor}, ns), "partition 0")
}

func TestScanLeavesFetchPanicIsAnErrorNotAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, anchor, ns)
	nc := ns.client()
	nc.HTTPClient = &http.Client{Transport: panicTransport{next: http.DefaultTransport, on: "/notary/leaves"}}
	cfg.Notary = nc
	requireInternalError(t, cfg, "the leaves fetch")
}

func TestScanRecordExistenceFetchPanicIsAnErrorNotAFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	cfg := tamperCfg(kp, anchor, ns)
	nc := ns.client()
	nc.HTTPClient = &http.Client{Transport: panicTransport{next: http.DefaultTransport, on: "/notary/record-existence"}}
	cfg.Notary = nc
	requireInternalError(t, cfg, "the record-existence fetch")
}
