//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// The Execute* actions call os.Exit, so they are driven through a re-executed
// test binary: the child runs the real action and the parent observes its exit
// code and output.
const execChildEnv = "MPE_BUNDLE_EXEC_CHILD"

func TestExecuteChild(t *testing.T) {
	mode := os.Getenv(execChildEnv)
	if mode == "" {
		t.Skip("helper for the subprocess tests")
	}
	args := []string{mode}
	for i, a := range os.Args {
		if a == "--" {
			args = append(args, os.Args[i+1:]...)
			break
		}
	}
	// Mirror the real CLI: flags parsed by urfave/cli, then the real action,
	// which exits the process.
	cmd := &cli.Command{Name: mode, Flags: freshFlags(), Action: Execute}
	if mode == "inspect" {
		cmd.Flags = []cli.Flag{&cli.BoolFlag{Name: "json"}}
		cmd.Action = ExecuteInspect
	}
	_ = cmd.Run(context.Background(), args)
	os.Exit(99) // the action must have exited
}

func runChild(t *testing.T, mode string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(exe, append([]string{"-test.run=^TestExecuteChild$", "--"}, args...)...) // #nosec G204 -- re-executes this test binary
	cmd.Env = append(os.Environ(), execChildEnv+"="+mode)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), out.String(), errb.String()
	}
	require.NoError(t, err)
	return 0, out.String(), errb.String()
}

func TestExecute_ExitsWithRunCode(t *testing.T) {
	t.Parallel()
	n, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	dir := t.TempDir()
	bundlePath := writeTempFile(t, dir, "b.mpeb", evidencetest.Marshal(b))
	keyPath := writeTempFile(t, dir, "k.pem", pemMLDSA(n.Pub))

	code, stdout, stderr := runChild(t, "verify", "--public-key", keyPath, bundlePath)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "RESULT:")

	code, _, stderr = runChild(t, "verify", bundlePath) // no --public-key
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--public-key is required")
}

func TestExecuteInspect_ExitsWithRunCode(t *testing.T) {
	t.Parallel()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	path := inspectBundleFile(t, evidencetest.NewBundle(batch))

	code, stdout, stderr := runChild(t, "inspect", path)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "NON-AUTHORITATIVE")

	code, _, stderr = runChild(t, "inspect", path, "extra")
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "exactly one bundle file")
}

func TestInspect_DecodeFailuresAndAnchors(t *testing.T) {
	t.Parallel()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_256)
	b := evidencetest.NewBundle(batch)
	b.RequestedIds = []string{"rec-a", "rec-b"}
	b.Records[0].RecordPb = []byte{0xff, 0xff, 0xff} // not a protobuf
	b.AnchorRefs = map[string]*notaryv1.AnchorRefs{
		batch.RootID: evidencetest.S3Anchor(notaryv1.HashAlgorithm_SHA_256, batch.Envelope, "k"),
	}
	// Extra roots covering each decode outcome, in sorted order.
	b.SignedRoots["a-garbage"] = []byte{0xff, 0xff, 0xff}
	b.SignedRoots["b-other"] = marshalEnv(t, &notaryv1.SignedEnvelope{PayloadType: "x/unknown", Payload: []byte("p")})
	b.SignedRoots["c-badpayload"] = marshalEnv(t, &notaryv1.SignedEnvelope{PayloadType: auditverify.RootPayloadType, Payload: []byte{0xff, 0xff}})
	head, err := proto.Marshal(&notaryv1.SignedHead{})
	require.NoError(t, err)
	b.SignedRoots["d-head"] = marshalEnv(t, &notaryv1.SignedEnvelope{PayloadType: auditverify.HeadPayloadType, Payload: head})

	doc := Inspect(b)
	require.NotEmpty(t, doc.Records[0].DecodeError)
	require.Empty(t, doc.Records[1].DecodeError)
	byID := map[string]InspectRoot{}
	for _, r := range doc.Roots {
		byID[r.RootID] = r
	}
	require.Contains(t, byID["a-garbage"].DecodeError, "SignedEnvelope")
	require.Contains(t, byID["b-other"].DecodeError, "neither a root nor a head")
	require.Contains(t, byID["c-badpayload"].DecodeError, "does not decode")
	require.Empty(t, byID["d-head"].DecodeError)
	require.Len(t, doc.Anchors, 1)

	var out bytes.Buffer
	writeInspectText(&out, doc)
	s := out.String()
	require.Contains(t, s, "Requested ids (declared, unsigned)")
	require.Contains(t, s, "AccessRecord: record_pb does not decode")
	require.Contains(t, s, "Merkle proof (unchecked)")
	require.Contains(t, s, "Anchor references for root "+batch.RootID)
	require.Contains(t, s, "neither a root nor a head")

	out.Reset()
	require.NoError(t, writeInspectJSON(&out, doc))
	require.True(t, json.Valid(out.Bytes()))

	// Through the command, covering the same paths end to end.
	code, stdout, stderr := runInspect(t, "--json", inspectBundleFile(t, b))
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "anchor_refs")
}

func marshalEnv(t *testing.T, e *notaryv1.SignedEnvelope) []byte {
	t.Helper()
	raw, err := proto.Marshal(e)
	require.NoError(t, err)
	return raw
}

func TestIndentJSON_InvalidFallsBackToEscapedRaw(t *testing.T) {
	t.Parallel()
	got := indentJSON(json.RawMessage("{not json\x1b"), "  ")
	require.NotContains(t, got, "\x1b")
	require.True(t, strings.HasPrefix(got, "  {not json"))
}

func TestMarshalProto_NilWhenUnrenderable(t *testing.T) {
	t.Parallel()
	// An invalid UTF-8 string field cannot be rendered by protojson.
	bad := &notaryv1.SignedEnvelope{PayloadType: "\xff\xfe"}
	require.Nil(t, marshalProto(bad))
}

func TestShortHexAndStatusLabel(t *testing.T) {
	t.Parallel()
	require.Equal(t, "0102", shortHex([]byte{1, 2}, 8))
	require.Equal(t, "0102…", shortHex([]byte{1, 2, 3}, 2))
	require.Equal(t, "VERIFIED", statusLabel(auditverify.StatusVerified))
	require.Equal(t, "TAMPERED", statusLabel(auditverify.StatusTampered))
	require.Equal(t, "other", statusLabel(auditverify.IntegrityStatus("other")))
}

func TestPrintResult_AnchorStatusLinesWithoutCounts(t *testing.T) {
	t.Parallel()
	for _, st := range []auditverify.AnchorStatus{auditverify.AnchorVerified, auditverify.AnchorFailed, auditverify.AnchorSkipped} {
		var out strings.Builder
		printResult(&out, auditverify.Result{ImmudbResult: &auditverify.ImmudbResult{Status: st, Detail: "d"}})
		require.Contains(t, out.String(), "immudb anchor: "+strings.ToUpper(string(st))+" — d")
	}
	for _, st := range []auditverify.AnchorStatus{auditverify.AnchorConsistent, auditverify.AnchorFailed, auditverify.AnchorSkipped} {
		var out strings.Builder
		printResult(&out, auditverify.Result{S3Result: &auditverify.S3Result{Status: st, Detail: "d"}})
		require.Contains(t, out.String(), "s3 anchor: ")
		require.Contains(t, out.String(), "— d")
	}
	// With counts present, the per-result detail line follows the counts line.
	var out strings.Builder
	printResult(&out, auditverify.Result{
		ImmudbCounts: &auditverify.AnchorCounts{Verified: 1, Total: 1},
		ImmudbResult: &auditverify.ImmudbResult{Status: auditverify.AnchorVerified, Detail: "idet"},
		S3Counts:     &auditverify.AnchorCounts{Verified: 1, Total: 1},
		S3Result:     &auditverify.S3Result{Status: auditverify.AnchorConsistent, Detail: "sdet"},
	})
	require.Contains(t, out.String(), "immudb anchor verified: idet")
	require.Contains(t, out.String(), "s3 anchor consistent: sdet")
}

func TestPrintResult_RootsOrderedByPartitionThenSeq(t *testing.T) {
	t.Parallel()
	mk := func(p uint32, from uint64) *auditverify.VerifiedEnvelope {
		return &auditverify.VerifiedEnvelope{Root: &notaryv1.SignedRoot{Partition: p, FromSeq: from}}
	}
	var out strings.Builder
	printResult(&out, auditverify.Result{Roots: map[string]*auditverify.VerifiedEnvelope{
		"z": mk(0, 1), "y": mk(1, 0), "x": mk(0, 5),
	}})
	s := out.String()
	require.Less(t, strings.Index(s, "Root z:"), strings.Index(s, "Root x:"))
	require.Less(t, strings.Index(s, "Root x:"), strings.Index(s, "Root y:"))
}
