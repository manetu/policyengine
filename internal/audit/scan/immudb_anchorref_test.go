//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
)

// TestImmudbAnchorRefFollowsTheBundleSchema checks that the immudb reference
// embedded in a counter-example bundle carries the fields the bundle schema
// defines for an ImmudbAnchor (spec "immudb anchor"): the database name, the
// transaction header fields, the inclusion proof and the entry hash that commits
// to the root's id and its serialized signed envelope, verbatim. An independent
// verifier reading a counter-example relies on the same fields as for any bundle.
func TestImmudbAnchorRefFollowsTheBundleSchema(t *testing.T) {
	t.Parallel()

	b32 := func(b byte) string {
		return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
	}
	envelope := []byte("serialized-signed-envelope")
	value := base64.StdEncoding.EncodeToString(envelope)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"token":"tok"}`)
	})
	mux.HandleFunc("/api/db/use/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"token":"tok2"}`)
	})
	mux.HandleFunc("/api/db/verifiable/get", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"entry":{"value":%q},"verifiableTx":{"tx":{"header":{"id":"7","prevAlh":%q,"ts":"1790000000","version":1,"nentries":1,"eH":%q,"blTxId":"6","blRoot":%q}},"signature":{"signature":"c2ln"}},"inclusionProof":{"terms":[]}}`,
			value, b32(1), b32(2), b32(3))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := &ImmudbClient{BaseURL: srv.URL, Database: "auditdb"}
	ref, err := client.AnchorRef(context.Background(), EnumeratedRoot{RootID: "root-1"})
	require.NoError(t, err)

	im := ref.GetImmudb()
	require.NotNil(t, im, "the anchor ref must carry an immudb anchor")
	assert.Equal(t, "auditdb", im.GetDatabase())
	assert.Equal(t, uint64(7), im.GetTxId())
	assert.Equal(t, uint32(1), im.GetTxNentries())
	assert.Equal(t, int64(1790000000), im.GetTxTs())
	assert.Equal(t, uint64(6), im.GetTxBlTxId())
	assert.Equal(t, bytes.Repeat([]byte{2}, 32), im.GetTxEh())
	assert.Equal(t, bytes.Repeat([]byte{1}, 32), im.GetTxPrevAlh())
	assert.Equal(t, bytes.Repeat([]byte{3}, 32), im.GetTxBlRoot())
	assert.Equal(t, []byte("sig"), im.GetStateSignature())
	assert.Len(t, im.GetTxHash(), 32, "immudb's own ALH stays SHA-256 sized")
	wantEntry, err := auditcore.ImmudbHTreeLeaf([]byte("root-1"), envelope)
	require.NoError(t, err)
	assert.Equal(t, wantEntry, im.GetEntryHash(), "the entry hash commits to the root id and the envelope bytes")
}

// The anchor freshness bound the operator chose (--max-anchor-delay) must reach
// the client that verifies every root's anchor.
func TestNewImmudbClientCarriesMaxAnchorDelay(t *testing.T) {
	t.Parallel()

	c, err := NewImmudbClient(ImmudbConfig{Host: "immudb.internal", Port: 3322, Database: "d", AllowInsecure: true, MaxAnchorDelay: 36 * time.Hour})
	require.NoError(t, err)
	assert.Equal(t, 36*time.Hour, c.MaxAnchorDelay)

	c, err = NewImmudbClient(ImmudbConfig{Host: "immudb.internal", Port: 3322, Database: "d", AllowInsecure: true})
	require.NoError(t, err)
	assert.Zero(t, c.MaxAnchorDelay, "unset selects the verifier's default")
}

// With no database named, the login scopes to immudb's default database, and
// the anchor must record that name: an anchor with no database fails every
// proof.
func TestNewImmudbClientNamesTheDefaultDatabase(t *testing.T) {
	t.Parallel()

	c, err := NewImmudbClient(ImmudbConfig{Host: "immudb.internal", Port: 3322, AllowInsecure: true})
	require.NoError(t, err)
	assert.Equal(t, "defaultdb", c.Database)
}

// immudbProofServer serves one root as a single-entry immudb transaction whose
// entries hash, accumulated linear hash and state signature are all genuine, so
// VerifyAnchorProof can pass its four-part check end to end. stored is the value
// the KV store returns for the root (the verbatim envelope when honest).
func immudbProofServer(t *testing.T, key *ecdsa.PrivateKey, db, rootID string, stored []byte, txTSSec int64) *httptest.Server {
	t.Helper()
	entryHash, err := auditcore.ImmudbHTreeLeaf([]byte(rootID), stored)
	require.NoError(t, err)
	prev := bytes.Repeat([]byte{1}, 32)
	blRoot := bytes.Repeat([]byte{3}, 32)
	alh, err := verify.ComputeImmudbALH(verify.ImmudbALHFields{
		TxID: 7, PrevALH: prev, TS: txTSSec, Version: 1, Nentries: 1, EH: entryHash, BlTxID: 6, BlRoot: blRoot,
	})
	require.NoError(t, err)
	payload := binary.BigEndian.AppendUint32(nil, uint32(len(db)))
	payload = append(payload, db...)
	payload = binary.BigEndian.AppendUint64(payload, 7)
	payload = append(payload, alh...)
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)

	b64 := base64.StdEncoding.EncodeToString
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, `{"token":"tok"}`) })
	mux.HandleFunc("/api/db/use/", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, `{"token":"tok2"}`) })
	mux.HandleFunc("/api/db/verifiable/get", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"entry":{"value":%q},"verifiableTx":{"tx":{"header":{"id":"7","prevAlh":%q,"ts":"%d","version":1,"nentries":1,"eH":%q,"blTxId":"6","blRoot":%q}},"signature":{"signature":%q}},"inclusionProof":{"terms":[]}}`,
			b64(stored), b64(prev), txTSSec, b64(entryHash), b64(blRoot), b64(sig))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// VerifyAnchorProof recomputes the immudb proof over the root's verbatim
// envelope: genuine material verifies for either hash algorithm; an anchor that
// holds other bytes than the envelope being checked does not.
func TestImmudbVerifyAnchorProofEndToEnd(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp := genTestKeyPairAlg(t, alg)
			root := rootAs("root-1", buildSignedRoot(t, kp, kp.placeholder(), 0, 1, 1, 0, 0, 1_790_000_000_000, "", nil))

			srv := immudbProofServer(t, key, "auditdb", "root-1", root.Envelope, 1_790_000_001)
			client := &ImmudbClient{BaseURL: srv.URL, Database: "auditdb"}
			res, err := client.VerifyAnchorProof(context.Background(), root, &key.PublicKey)
			require.NoError(t, err)
			assert.True(t, res.OK, res.Detail)

			// The anchor holds a different envelope than the one enumerated.
			other := rootAs("root-1", buildSignedRoot(t, kp, kp.digest([]byte("other")), 0, 1, 1, 0, 0, 1_790_000_000_000, "", nil))
			srv2 := immudbProofServer(t, key, "auditdb", "root-1", other.Envelope, 1_790_000_001)
			res, err = (&ImmudbClient{BaseURL: srv2.URL, Database: "auditdb"}).VerifyAnchorProof(context.Background(), root, &key.PublicKey)
			require.NoError(t, err)
			assert.False(t, res.OK)
			assert.Contains(t, res.Detail, "entry_hash_invalid")

			// A different immudb key: the state signature does not verify.
			wrong, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			res, err = client.VerifyAnchorProof(context.Background(), root, &wrong.PublicKey)
			require.NoError(t, err)
			assert.False(t, res.OK)
			assert.Contains(t, res.Detail, "state_signature_invalid")
		})
	}
}
