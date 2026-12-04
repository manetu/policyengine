//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/manetu/policyengine/pkg/audit/verify"
)

// ImmudbClient is a direct client for immudb's embedded REST gateway, using the
// requests the audit integrity specification ("immudb layout") describes:
// login (POST /api/login, base64-encoded credentials), an optional
// per-database token re-scope (GET /api/db/use/<db>), verifiable KV reads
// (POST /api/db/verifiable/get), and the untrusted SQL discovery index
// (POST /api/db/sqlquery). All paths are mounted under /api with NO
// api/v1 prefix and NO <database> path segment (the session token is
// already db-scoped).
type ImmudbClient struct {
	BaseURL    string // e.g. "https://immudb.internal:8080"
	Database   string
	Username   string
	Password   string
	HTTPClient *http.Client
	// MaxAnchorDelay bounds how long after a root was sealed it may have been
	// anchored (see verify.VerifyImmudbAnchor); zero selects the default.
	MaxAnchorDelay time.Duration

	mu    sync.Mutex
	token string
}

const rootsIndexTable = "notary_root_index"

// proofFailure wraps a content-level anchor-proof problem (root not found,
// malformed stored value, a header that is not ALH-recomputable) -- as
// opposed to a transport/infrastructure error reaching the anchor at all.
// VerifyAnchorProof unwraps this into a graceful AnchorProofResult{OK:
// false}; any other error aborts the scan, since a network blip must never
// silently manufacture a false tamper finding.
type proofFailure struct{ detail string }

func (e *proofFailure) Error() string { return e.detail }

func newProofFailure(format string, args ...interface{}) error {
	return &proofFailure{detail: fmt.Sprintf(format, args...)}
}

func (c *ImmudbClient) httpClient() *http.Client {
	return noRedirects(c.HTTPClient)
}

func (c *ImmudbClient) Tier() string { return "immudb:cryptographic-tamper-evidence" }

// AnchorDelayBound is the effective bound on how long after a root was sealed it
// may have been anchored, which this client applies to every root it verifies
// (verify.VerifyImmudbAnchor): MaxAnchorDelay with zero resolved to
// verify.DefaultMaxAnchorDelay, and verify.NoAnchorDelayLimit returned as 0,
// meaning no limit. A checkpoint records it, so a resume cannot
// quietly judge the remaining roots against a different bound than the ones
// already verified.
func (c *ImmudbClient) AnchorDelayBound() time.Duration {
	switch c.MaxAnchorDelay {
	case 0:
		return verify.DefaultMaxAnchorDelay
	case verify.NoAnchorDelayLimit:
		return 0
	}
	return c.MaxAnchorDelay
}

// --- AnchorHead ---

func latestPtrKey(partition int) string {
	return "partition-" + strconv.Itoa(partition) + "-latest"
}

func (c *ImmudbClient) AnchorHead(ctx context.Context, partition int) (*AnchorPointer, error) {
	entry, err := c.verifiableGet(ctx, latestPtrKey(partition))
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	valueBytes, err := base64.StdEncoding.DecodeString(entry.Entry.Value)
	if err != nil {
		return nil, &MalformedHeadError{Partition: partition, Detail: fmt.Sprintf("the stored value is not valid base64: %v", err)}
	}
	return parseSignedHead(partition, fmt.Sprintf("key %q", latestPtrKey(partition)), valueBytes)
}

var _ AnchorClient = (*ImmudbClient)(nil)
