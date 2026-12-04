//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// spoofSeq is a cursor-up + line-clear sequence followed by a forged verdict
// line: per this tool's threat model a bundle is exactly what an adversary
// controls, and none of it may reach the terminal verbatim.
const spoofSeq = "\x1b[2K\x1b[1A\rRESULT: OK (exit 0)"

// escapedSpoof is spoofSeq as the verifier prints it.
const escapedSpoof = `\x1b[2K\x1b[1A\x0dRESULT: OK (exit 0)`

func requireInert(t *testing.T, stdout string, msgAndArgs ...interface{}) {
	t.Helper()
	require.NotContains(t, stdout, "\x1b", msgAndArgs...)
	require.NotContains(t, stdout, "\r", msgAndArgs...)
	verdicts := 0
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "RESULT:") {
			verdicts++
		}
	}
	require.Equal(t, 1, verdicts, "the injected text must not render as a second verdict line")
}

// A record whose (genuinely bound) id itself carries escape sequences cannot be
// rejected by the id binding, so it must render inertly.
func TestRun_MaliciousRecordIDCannotSpoofTerminal(t *testing.T) {
	t.Parallel()
	n := notaryFor(notaryv1.HashAlgorithm_SHA_384)
	batch := batchOf(n, evidencetest.BatchOpts{}, 0,
		evidencetest.RecordPB("rec-a"+spoofSeq, "x"), evidencetest.RecordPB("rec-b", "x"))
	b := evidencetest.NewBundle(batch)
	b.RequestedIds = []string{"rec-a" + spoofSeq, "rec-b" + spoofSeq}
	// tamper record-b so the genuine verdict is a failure
	b.Records[1].RecordPb = evidencetest.RecordPB("rec-b", "edited")

	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 1, code, "record-b's genuine tamper must still drive the exit code")
	requireInert(t, stdout)
	require.Contains(t, stdout, "Record rec-a"+escapedSpoof+": VERIFIED")
	require.Contains(t, stdout, "not in requested_ids: [rec-b]")
	require.Contains(t, stdout, "missing from bundle: [rec-b"+escapedSpoof+"]")
	require.Contains(t, stdout, "RESULT: FAILED (exit 1)")
}

func TestRun_MaliciousRecordIDRelabelRendersInertly(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.Records[0].RecordId = "rec-a" + spoofSeq // no longer the id embedded in record_pb
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 1, code)
	requireInert(t, stdout)
	require.Contains(t, stdout, "Record rec-a"+escapedSpoof+": TAMPERED (record_id mismatch:")
}

func TestRun_MaliciousDuplicateAndRootIDsRenderInertly(t *testing.T) {
	t.Parallel()
	dupID := "dup" + spoofSeq
	n2 := notaryFor(notaryv1.HashAlgorithm_SHA_384)
	batch := batchOf(n2, evidencetest.BatchOpts{}, 0,
		evidencetest.RecordPB(dupID, "a"), evidencetest.RecordPB(dupID, "b"))
	b := evidencetest.NewBundle(batch)
	b.SignedRoots["root"+spoofSeq] = b.SignedRoots[batch.RootID]
	b.AnchorRefs["root"+spoofSeq] = evidencetest.S3Anchor(notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())

	code, stdout, _ := verifyBundle(t, n2, b)
	require.Equal(t, 1, code)
	requireInert(t, stdout)
	require.Contains(t, stdout, "Duplicate records: FAIL — record id dup"+escapedSpoof)
	require.Contains(t, stdout, "Root id: FAIL")
}

func TestRun_MaliciousRepeatedRequestedIDRendersInertly(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.RequestedIds = []string{"rec-a", "rec-b", "x" + spoofSeq, "x" + spoofSeq}
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 1, code)
	requireInert(t, stdout)
	require.Contains(t, stdout, "requested_ids repeats: [x"+escapedSpoof+"]")
}

func TestRun_MaliciousAnchorFieldsRenderInertly(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	refs := evidencetest.S3Anchor(notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	s3 := refs.Refs[0].GetS3()
	s3.Bucket, s3.VersionId = "b"+spoofSeq, "v"+spoofSeq
	b.AnchorRefs[batch.RootID] = refs
	code, stdout, _ := verifyBundle(t, n, b)
	require.Equal(t, 0, code, stdout)
	requireInert(t, stdout)
	require.Contains(t, stdout, "aws s3api head-object")

	// a spoofed key fails the binding; its text still renders inertly, and no
	// fetch command is offered for it
	s3.Key = "k" + spoofSeq
	code, stdout, _ = verifyBundle(t, n, b)
	require.Equal(t, 1, code, stdout)
	requireInert(t, stdout)
	require.NotContains(t, stdout, "aws s3api head-object")
}

// printResult is also exercised directly for bundle-derived strings the real
// verifier would reject earlier.
func TestPrintResult_BundleDerivedStringsRenderInertly(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	printResult(&out, auditverify.Result{
		Records:        []auditverify.RecordResult{{RecordID: "r" + spoofSeq, Status: auditverify.StatusVerified, Detail: spoofSeq, RootID: "x"}},
		RootSigOK:      true,
		ChainStatus:    auditverify.ChainCaveat,
		ChainDetail:    "prev_root_id " + spoofSeq + " missing",
		SetStatus:      auditverify.SetComplete,
		HashAlgProblem: "mixed " + spoofSeq,
		AnchorCmds: map[string]string{
			"s3 " + spoofSeq: "aws s3api head-object --bucket 'x" + spoofSeq + "'",
			"immudb":         "immudb database 'x" + spoofSeq + "'",
		},
		RootIDMismatches: []string{"root " + spoofSeq},
		Duplicates: []auditverify.DuplicateID{{RecordID: "d" + spoofSeq, Identical: true,
			Positions: []auditverify.DuplicatePosition{{Offset: 1}, {Offset: 2}}}},
	})
	stdout := out.String()
	requireInert(t, stdout)
	require.Contains(t, stdout, escapedSpoof)
}

func TestBundleHeadline(t *testing.T) {
	t.Parallel()
	rec := func(s auditverify.IntegrityStatus) auditverify.RecordResult {
		return auditverify.RecordResult{Status: s}
	}
	v, bad := auditverify.StatusVerified, auditverify.StatusTampered

	cases := []struct {
		name   string
		result auditverify.Result
		want   string
	}{
		{"empty", auditverify.Result{}, "Bundle contains no records — nothing verified"},
		{"one verified", auditverify.Result{Records: []auditverify.RecordResult{rec(v)}, DistinctRecords: 1, SetStatus: auditverify.SetComplete}, "All 1 bundled record verified"},
		{"several verified", auditverify.Result{Records: []auditverify.RecordResult{rec(v), rec(v)}, DistinctRecords: 2, SetStatus: auditverify.SetComplete}, "All 2 bundled records verified"},
		{"duplicate counts once", auditverify.Result{Records: []auditverify.RecordResult{rec(v), rec(v), rec(v)}, DistinctRecords: 2, SetStatus: auditverify.SetComplete},
			"All 2 distinct records verified (3 bundled leaves; a record id at several positions counts once)"},
		{"partly verified", auditverify.Result{Records: []auditverify.RecordResult{rec(v), rec(bad)}, DistinctRecords: 2, SetStatus: auditverify.SetIncomplete},
			"Bundle NOT fully verified: 1 of 2 bundled leaves verified (2 distinct record ids)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, bundleHeadline(c.result))
		})
	}
}

func TestPrintResult_NeverEmitsResultSetLineOrSignatureWording(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	printResult(&out, auditverify.Result{
		Records:   []auditverify.RecordResult{{RecordID: "x", Status: auditverify.StatusVerified, Detail: "leaf hash and merkle inclusion under the signed root verified"}},
		RootSigOK: true, ChainStatus: auditverify.ChainOK, SetStatus: auditverify.SetComplete,
	})
	require.NotContains(t, out.String(), "Result set:")
	require.NotContains(t, out.String(), "UNVERIFIED")
}

func TestPrintResult_ImmudbAnchorSurfacesDetail(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	printResult(&out, auditverify.Result{
		SetStatus: auditverify.SetComplete, ChainStatus: auditverify.ChainOK, RootSigOK: true,
		ImmudbResult: &auditverify.ImmudbResult{Status: auditverify.AnchorVerified, Detail: "immudb anchor verified for 1 of 2 roots; 1 skipped"},
	})
	require.Contains(t, out.String(), "immudb anchor: VERIFIED — immudb anchor verified for 1 of 2 roots; 1 skipped")
}

func TestPrintResult_SetAnchorFourStates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		counts auditverify.AnchorCounts
		want   string
	}{
		{auditverify.AnchorCounts{Verified: 2, Total: 2}, "immudb anchor: VERIFIED — 2 verified, 0 failed, 0 skipped across 2 root(s)"},
		{auditverify.AnchorCounts{Verified: 1, Skipped: 1, Total: 2}, "immudb anchor: PARTIAL — 1 verified, 0 failed, 1 skipped across 2 root(s)"},
		{auditverify.AnchorCounts{Failed: 1, Skipped: 1, Total: 2}, "immudb anchor: FAILED — 0 verified, 1 failed, 1 skipped across 2 root(s)"},
		{auditverify.AnchorCounts{}, "immudb anchor: SKIPPED — 0 verified, 0 failed, 0 skipped across 0 root(s)"},
	}
	for _, tc := range cases {
		c := tc.counts
		var out strings.Builder
		printResult(&out, auditverify.Result{ImmudbCounts: &c})
		require.Contains(t, out.String(), tc.want)
	}
}
