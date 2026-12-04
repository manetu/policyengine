//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// scanClean runs the standard clean two-root window with cfg tweaks applied.
func scanClean(t *testing.T, ns *fakeNotaryServer, kp testKeyPair, anchor *fakeAnchorClient, tweak func(*Config)) Result {
	t.Helper()
	cfg := Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	}
	if tweak != nil {
		tweak(&cfg)
	}
	result, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	return result
}

func contentFindings(r Result) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.Kind == "record-content" {
			out = append(out, f)
		}
	}
	return out
}

func TestScanContentVerifiedByDefault(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 0, result.ExitCode, "findings: %+v", result.Findings)
	assert.True(t, result.ContentVerified)
	assert.Equal(t, 5, result.RecordsContentVerified, "every found record's stored bytes must have been hashed")
	assert.False(t, ns.skipSeen.Load(), "the default scan must ask for the stored bytes")
}

// The gap this feature closes: a record's stored bytes are edited in place
// while the leaf hash reported for it (leaf_hash_b64) is left alone. The leaf-hash
// check alone passes; the content check must not.
func TestScanEditedRecordBytesWithIntactLeafHashIsFinding(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	victim := ns.leaves["root-0"][1]
	ns.content[victim.ID] = gzipB64(t, []byte("edited after sealing"))

	result := scanClean(t, ns, kp, anchor, nil)
	assert.Equal(t, 2, result.ExitCode)
	cf := contentFindings(result)
	require.Len(t, cf, 1)
	assert.Equal(t, victim.ID, cf[0].RecordID)
	assert.Equal(t, "root-0", cf[0].RootID)
	require.NotNil(t, cf[0].Offset)
	require.NotNil(t, cf[0].LeafIndex)
	assert.Equal(t, victim.Seq, *cf[0].Offset)
	assert.Equal(t, victim.LeafIndex, *cf[0].LeafIndex)
	assert.Contains(t, cf[0].Detail, "do not hash to the anchor-verified leaf hash")
	assert.True(t, cf[0].ContentDecoded, "a decodable mismatch is flagged so the counter-example can re-fetch the modified bytes")
	require.NotNil(t, result.Pinpointed)
	assert.Equal(t, victim.ID, result.Pinpointed.RecordID)

	recs, err := BuildCounterExampleRecords(context.Background(), ns.client(), cf[0], anchor.windows[0][0])
	require.NoError(t, err)
	require.Len(t, recs, 1)
	assert.Equal(t, []byte("edited after sealing"), recs[0].RecordPb, "the modified bytes are re-fetched for the counter-example")
	assert.Equal(t, victim.LeafIndex, int64(recs[0].Proof.LeafIndex))
	for _, f := range result.Findings {
		assert.NotEqual(t, KindRecordExistence, f.Kind, "the reported leaf hash is intact, so only the content check may fire: %+v", f)
	}
	assert.Equal(t, 4, result.RecordsContentVerified, "the other records still verify")
}

// The proxy is untrusted and is asked for the leaves a second time when the
// counter-example is built. If its second answer no longer reproduces the
// signed root_hash, no proof built from it may be embedded.
func TestBuildCounterExampleRecordsRejectsLeavesThatNoLongerMatchTheSignedRoot(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	victim := ns.leaves["root-0"][1]
	ns.content[victim.ID] = gzipB64(t, []byte("edited after sealing"))
	result := scanClean(t, ns, kp, anchor, nil)
	cf := contentFindings(result)
	require.Len(t, cf, 1)

	// The proxy now answers with a different leaf order/content for the root.
	other := ns.leaves["root-0"][0]
	ns.leaves["root-0"][1].LeafHashB64 = other.LeafHashB64

	recs, err := BuildCounterExampleRecords(context.Background(), ns.client(), cf[0], anchor.windows[0][0])
	require.NoError(t, err)
	assert.Empty(t, recs, "a leaf set that does not reproduce the signed root must not supply proofs")
}

func TestScanUndecodableOrMissingContentIsFinding(t *testing.T) {
	bomb := func(t *testing.T) string {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, err := zw.Write(make([]byte, maxRecordPBBytes+1)) // zeros: tiny when gzipped
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		return base64.StdEncoding.EncodeToString(buf.Bytes())
	}
	cases := []struct {
		name   string
		setup  func(t *testing.T, ns *fakeNotaryServer, id string)
		detail string
	}{
		{"not base64", func(_ *testing.T, ns *fakeNotaryServer, id string) { ns.content[id] = "!!!not-base64!!!" }, "not valid base64"},
		{"not gzip", func(_ *testing.T, ns *fakeNotaryServer, id string) {
			ns.content[id] = base64.StdEncoding.EncodeToString([]byte("plain bytes, no gzip header"))
		}, "not valid gzip"},
		{"gzip bomb over the cap", func(t *testing.T, ns *fakeNotaryServer, id string) { ns.content[id] = bomb(t) }, "decompresses to more than"},
		{"content null", func(_ *testing.T, ns *fakeNotaryServer, id string) { ns.noContent[id] = true }, "missing or empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp, anchor, ns := setupClean(t)
			id := ns.leaves["root-0"][0].ID
			tc.setup(t, ns, id)
			result := scanClean(t, ns, kp, anchor, nil)
			assert.Equal(t, 2, result.ExitCode)
			cf := contentFindings(result)
			require.Len(t, cf, 1)
			assert.Equal(t, id, cf[0].RecordID)
			assert.Contains(t, cf[0].Detail, tc.detail)
			assert.False(t, cf[0].ContentDecoded, "undecodable/absent content has no bytes to embed")
		})
	}
}

// --skip-content: no bytes requested, nothing hashed, and the Result says so,
// so a caller can never mistake the clean verdict for a content attestation.
func TestScanSkipContentIsExistenceOnlyAndSaysSo(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	victim := ns.leaves["root-0"][1]
	ns.content[victim.ID] = gzipB64(t, []byte("edited after sealing"))

	result := scanClean(t, ns, kp, anchor, func(c *Config) { c.SkipContent = true })
	assert.Equal(t, 0, result.ExitCode, "existence-only: an in-place content edit is, by design, not examined")
	assert.False(t, result.ContentVerified)
	assert.Equal(t, 0, result.RecordsContentVerified)
	assert.True(t, ns.skipSeen.Load(), "skip_content must be sent so the server omits the bytes")
}

func TestCheckRecordContentUnit(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			id := "rec-x"
			pb := recordPBFor(id)
			leaf := LeafRow{ID: id, Seq: 7, LeafIndex: 2, LeafHashB64: auditcore.B64URLEncode(mustDigest(alg, pb))}

			assert.Nil(t, checkRecordContent(alg, RecordExistenceRow{ID: id, Found: true, RecordPBGzB64: gzipB64(t, pb)}, leaf, 0, "r"))

			f := checkRecordContent(alg, RecordExistenceRow{ID: id, Found: true, RecordPBGzB64: gzipB64(t, []byte("other")), LeafHashB64: leaf.LeafHashB64}, leaf, 3, "r")
			require.NotNil(t, f)
			assert.Equal(t, KindRecordContent, f.Kind)
			assert.Equal(t, 3, f.Partition)
			assert.True(t, f.ContentDecoded)

			// The same bytes hashed under the OTHER algorithm do not match the leaf.
			other := notaryv1.HashAlgorithm_SHA_256
			if alg == other {
				other = notaryv1.HashAlgorithm_SHA_384
			}
			assert.NotNil(t, checkRecordContent(other, RecordExistenceRow{ID: id, Found: true, RecordPBGzB64: gzipB64(t, pb)}, leaf, 0, "r"))

			// An undecodable anchored leaf hash can never be matched: fail closed.
			bad := leaf
			bad.LeafHashB64 = "!!"
			assert.NotNil(t, checkRecordContent(alg, RecordExistenceRow{ID: id, Found: true, RecordPBGzB64: gzipB64(t, pb)}, bad, 0, "r"))
		})
	}
}

// The counter-example for a decodable content mismatch embeds the modified
// bytes with the anchored leaf hash and a genuine inclusion proof; the offline
// verifier (the engine behind `mpe audit bundle verify`) must independently grade it
// TAMPERED on a leaf-hash mismatch, for either hash algorithm.
func TestCounterExampleBundleForContentTamperRoundTrips(t *testing.T) {
	for _, alg := range hashAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			kp, anchor, ns := setupCleanAlg(t, alg)
			ids := useRealRootIDs(t, kp, anchor, ns)
			victim := ns.leaves[ids[0]][1]
			ns.content[victim.ID] = gzipB64(t, []byte("edited after sealing"))
			result := scanClean(t, ns, kp, anchor, nil)
			require.NotNil(t, result.Pinpointed)
			finding := *result.Pinpointed
			require.Equal(t, KindRecordContent, finding.Kind)

			root := anchor.windows[0][0]
			records, err := BuildCounterExampleRecords(context.Background(), ns.client(), finding, root)
			require.NoError(t, err)
			bundle, err := BuildCounterExampleBundle(finding, root, nil, fakeAnchorRef(root), records)
			require.NoError(t, err)

			path := filepath.Join(t.TempDir(), "content-counter-example.mpeb")
			require.NoError(t, WriteCounterExampleBundle(path, bundle))

			vr, err := verify.VerifyBundle(readBackBundle(t, path), kp.ring, 2000, verify.Options{})
			require.NoError(t, err)
			assert.Equal(t, 1, vr.ExitCode)
			assert.True(t, vr.RootSigOK)
			require.Len(t, vr.Records, 1)
			assert.Equal(t, verify.StatusTampered, vr.Records[0].Status)
			assert.Contains(t, vr.Records[0].Detail, "leaf hash mismatch")
			assert.Equal(t, victim.ID, vr.Records[0].RecordID)
		})
	}
}

func TestCounterExampleBundleAcceptsRecordContentKindWithoutRecord(t *testing.T) {
	kp := genTestKeyPair(t)
	b1 := buildBatch(t, kp, 0, 1, 0, 3, 1000, "", nil)
	root := rootAs("root-0", b1.root)
	_, err := BuildCounterExampleBundle(Finding{Kind: "record-content", RootID: "root-0", RecordID: b1.leaves[0].ID}, root, nil, nil, nil)
	require.NoError(t, err)
}

// An undecodable or absent stored record has nothing to embed: no records are
// built, and the bundle is a proof of absent content.
func TestBuildCounterExampleRecordsOnlyForPinpointedShapes(t *testing.T) {
	_, anchor, ns := setupClean(t)
	root := anchor.windows[0][0]
	for _, f := range []Finding{
		{Kind: KindRecordExistence, RootID: "root-0", RecordID: "x"},                                           // an absence
		{Kind: KindRecordContent, RootID: "root-0", RecordID: "x", ContentDecoded: false},                      // undecodable content
		{Kind: KindBatchDensity, RootID: "root-0"},                                                             // untrusted leaves
		{Kind: KindRecordContent, RootID: "root-0", ContentDecoded: true, LeafIndex: int64Ptr(0)},              // no id to fetch
		{Kind: KindRecordContent, RootID: "root-0", RecordID: ns.leaves["root-0"][0].ID, ContentDecoded: true}, // no leaf index
	} {
		recs, err := BuildCounterExampleRecords(context.Background(), ns.client(), f, root)
		require.NoError(t, err)
		assert.Empty(t, recs, "%+v", f)
	}
}

// Findings past the in-memory cap are counted and streamed, not retained; the
// first pinpointable finding survives the cap so a counter-example can still
// be built.
type captureSink struct {
	got    []Finding
	resets int
}

func (s *captureSink) WriteFinding(f Finding) error { s.got = append(s.got, f); return nil }
func (s *captureSink) Reset() error                 { s.got, s.resets = nil, s.resets+1; return nil }

func TestScanFindingsCappedInMemoryButFullyStreamed(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	for _, l := range ns.leaves["root-0"] {
		ns.content[l.ID] = gzipB64(t, []byte("edited "+l.ID))
	}
	sink := &captureSink{}
	result := scanClean(t, ns, kp, anchor, func(c *Config) {
		c.MaxFindingsInMemory = 2
		c.FindingSink = sink
	})
	assert.Equal(t, 2, result.ExitCode)
	assert.Greater(t, result.FindingsTotal, 2)
	assert.Len(t, result.Findings, 2)
	assert.True(t, result.FindingsTruncated)
	assert.Len(t, sink.got, result.FindingsTotal, "the sink receives every finding")
	assert.Equal(t, result.FindingsTotal, result.FindingsByKind["record-content"])
	require.NotNil(t, result.Pinpointed)

	counts := scanClean(t, ns, kp, anchor, func(c *Config) { c.MaxFindingsInMemory = -1 })
	assert.Empty(t, counts.Findings, "a negative cap retains none")
	assert.Equal(t, 2, counts.ExitCode)
	assert.Equal(t, result.FindingsTotal, counts.FindingsTotal)
}
