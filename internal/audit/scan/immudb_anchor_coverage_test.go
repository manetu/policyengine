//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func b64of(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// anchorEntry renders a verifiable/get answer for an immudb transaction. Each
// zero-valued string field takes a well-formed default.
type anchorEntry struct {
	value, id, prevAlh, eh, blRoot, blTxID, version, nentries string
	metadata, sig, pub                                        string
	terms                                                     string // JSON array body
}

func (e anchorEntry) json() string {
	def := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	return fmt.Sprintf(`{"entry":{"value":%q},"verifiableTx":{"tx":{"header":{"id":%q,"prevAlh":%q,"ts":"1790000000","version":%s,"nentries":%s,"eH":%q,"blTxId":%q,"blRoot":%q%s}},"signature":{"publicKey":%q,"signature":%q}},"inclusionProof":{"terms":[%s]}}`,
		def(e.value, "eA=="), def(e.id, "7"), def(e.prevAlh, b64of(1)),
		def(e.version, "1"), def(e.nentries, "1"),
		def(e.eh, b64of(2)), def(e.blTxID, "6"), def(e.blRoot, b64of(3)),
		e.metadata, e.pub, e.sig, e.terms)
}

func TestImmudbAnchorProofContentFailuresAreGraceful(t *testing.T) {
	cases := []struct {
		name  string
		entry *anchorEntry // nil = key not found
		want  string
	}{
		{"root not found", nil, "not found in immudb KV store"},
		{"malformed value", &anchorEntry{value: "!!!"}, "malformed entry value"},
		{"header without eH", &anchorEntry{eh: "-"}, "malformed eH"},
		{"metadata present", &anchorEntry{metadata: `,"metadata":{"a":1}`}, "non-empty metadata"},
		{"malformed prevAlh", &anchorEntry{prevAlh: "!!!"}, "malformed prevAlh"},
		{"malformed blRoot", &anchorEntry{blRoot: "!!!"}, "malformed blRoot"},
		{"prevAlh wrong length", &anchorEntry{prevAlh: "AAAA"}, "tx_prev_alh"},
		{"bad inclusion term", &anchorEntry{terms: `"!!!"`}, "malformed inclusion proof term 0"},
		{"bad state signature", &anchorEntry{sig: "!!!"}, "malformed state signature"},
		{"negative tx id", &anchorEntry{id: "-5"}, "tx_id must be non-negative"},
		{"negative bl tx id", &anchorEntry{blTxID: "-5"}, "tx_bl_tx_id must be non-negative"},
		{"negative nentries", &anchorEntry{nentries: "-1"}, "uint32 range"},
		{"version too large", &anchorEntry{version: "99999999999"}, "unsupported immudb tx header version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := scriptedClient(func(path, _ string, _ []byte, _ int) *scripted {
				if path != "/api/db/verifiable/get" {
					return nil
				}
				if tc.entry == nil {
					return &scripted{code: 404, body: `{"error":"key not found"}`}
				}
				return &scripted{code: 200, body: tc.entry.json()}
			})
			res, err := c.VerifyAnchorProof(context.Background(), EnumeratedRoot{RootID: "root-1"}, nil)
			require.NoError(t, err, "a content problem is a finding, not a scan abort")
			assert.False(t, res.OK)
			assert.Contains(t, res.Detail, tc.want)

			_, err = c.AnchorRef(context.Background(), EnumeratedRoot{RootID: "root-1"})
			var pf *proofFailure
			require.ErrorAs(t, err, &pf)
		})
	}
}

func TestImmudbAnchorProofTransportFailureAborts(t *testing.T) {
	c := scriptedClient(failGet("root-1", &scripted{err: errors.New("boom")}))
	_, err := c.VerifyAnchorProof(context.Background(), EnumeratedRoot{RootID: "root-1"}, nil)
	require.Error(t, err, "a network failure must not become a false tamper finding")
	assert.Contains(t, err.Error(), "verify-anchor-proof")
	assert.Contains(t, err.Error(), "anchor-ref: fetch failed")

	_, err = c.AnchorRef(context.Background(), EnumeratedRoot{RootID: "root-1"})
	require.Error(t, err)
	var pf *proofFailure
	assert.False(t, errors.As(err, &pf))
}

func TestImmudbAnchorEntryHashFailure(t *testing.T) {
	// A root-id too long for immudb's 16-bit key length cannot be hashed.
	long := strings.Repeat("k", 70000)
	c := scriptedClient(func(path, _ string, _ []byte, _ int) *scripted {
		if path == "/api/db/verifiable/get" {
			return &scripted{code: 200, body: anchorEntry{}.json()}
		}
		return nil
	})
	res, err := c.VerifyAnchorProof(context.Background(), EnumeratedRoot{RootID: long}, nil)
	require.NoError(t, err)
	assert.False(t, res.OK)
}

func TestImmudbAnchorToleratesUndecodablePublicKeyAndMissingSignature(t *testing.T) {
	c := scriptedClient(func(path, _ string, _ []byte, _ int) *scripted {
		if path == "/api/db/verifiable/get" {
			return &scripted{code: 200, body: anchorEntry{pub: "!!!"}.json()}
		}
		return nil
	})
	ref, err := c.AnchorRef(context.Background(), EnumeratedRoot{RootID: "root-1"})
	require.NoError(t, err)
	im := ref.GetImmudb()
	require.NotNil(t, im)
	assert.Empty(t, im.StatePubkey)
	assert.Empty(t, im.StateSignature)
}
