//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func genKeyPair(t *testing.T) (*mldsa.PublicKey, *mldsa.PrivateKey) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	return priv.PublicKey(), priv
}

func pemPublicKey(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	return string(pem.EncodeToMemory(block))
}

func writeTempFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// freshFlags returns copies of the package-level Flags so each runCmd call
// parses into its own flag instances -- urfave/cli/v3 flags carry parse
// state (e.g. IsSet) on the shared flag struct itself, so reusing Flags's
// pointers directly across calls would leak "was this flag set" state from
// one test's cmd.Run into the next (mirrors verify/record's identical need).
func freshFlags() []cli.Flag {
	fresh := make([]cli.Flag, len(Flags))
	for i, f := range Flags {
		switch v := f.(type) {
		case *cli.StringFlag:
			cp := *v
			fresh[i] = &cp
		case *cli.StringSliceFlag:
			cp := *v
			fresh[i] = &cp
		case *cli.IntFlag:
			cp := *v
			fresh[i] = &cp
		case *cli.BoolFlag:
			cp := *v
			fresh[i] = &cp
		default:
			fresh[i] = f
		}
	}
	return fresh
}

func runCmd(t *testing.T, args []string) (exitCode int, stdout, stderr string) {
	t.Helper()
	var captured *cli.Command
	cmd := &cli.Command{
		Name:  "completeness",
		Flags: freshFlags(),
		Action: func(_ context.Context, c *cli.Command) error {
			captured = c
			return nil
		},
	}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"completeness"}, args...)))

	var outBuf, errBuf bytes.Buffer
	code := Run(context.Background(), captured, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

// validImmudbKeyPath writes an ECDSA P-256 public key, the kind immudb signs its
// state with, as --immudb-public-key requires.
func validImmudbKeyPath(t *testing.T, dir string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return writeTempFile(t, dir, "immudb-key.pem", []byte(pemPublicKey(t, &priv.PublicKey)))
}

func validNotaryKeyPath(t *testing.T, dir string) string {
	t.Helper()
	pub, _ := genKeyPair(t)
	return writeTempFile(t, dir, "notary-key.pem", []byte(pemPublicKey(t, pub)))
}

// baseArgs returns a minimally-valid arg set (partitions/from-ts/to-ts/
// notary-public-key/notary-url) that later tests extend with one deliberately
// broken or missing flag, isolating exactly one validation failure per test.
func baseArgs(t *testing.T, dir string) []string {
	t.Helper()
	return []string{
		"--partitions", "0",
		"--from-ts", "0",
		"--to-ts", "1796100000000",
		"--notary-public-key", validNotaryKeyPath(t, dir),
		"--notary-url", "https://notary.example.internal",
	}
}

// ---------------------------------------------------------------------------
// parsePartitions
// ---------------------------------------------------------------------------

func TestParsePartitions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw     string
		want    []int
		wantErr bool
	}{
		{raw: "0", want: []int{0}},
		{raw: "0,1,2", want: []int{0, 1, 2}},
		{raw: "0,2,4-6", want: []int{0, 2, 4, 5, 6}},
		{raw: "1,1,2", want: []int{1, 2}}, // dedup
		{raw: "2-0", wantErr: true},       // descending range
		{raw: "abc", wantErr: true},
		{raw: "", wantErr: true},
		{raw: "  ", wantErr: true},
		{raw: ",", wantErr: true}, // separators only: nothing to scan
		{raw: " , ,", wantErr: true},
		{raw: "-1", wantErr: true},
		{raw: "-1-2", wantErr: true},
		{raw: "0,-3", wantErr: true},
		{raw: "0-2000000000", wantErr: true}, // unbounded range
	}
	for _, c := range cases {
		got, err := parsePartitions(c.raw)
		if c.wantErr {
			require.Error(t, err, "input %q", c.raw)
			continue
		}
		require.NoError(t, err, "input %q", c.raw)
		require.Equal(t, c.want, got, "input %q", c.raw)
	}
}

// ---------------------------------------------------------------------------
// Run: flag/config validation (exit 3), no network required -- every path
// below fails before any anchor/notary client is ever constructed.
// ---------------------------------------------------------------------------

// --partitions is optional: omitting it means every partition, so the first
// validation failure is whatever comes next (here the missing notary key).
func TestRun_OmittedPartitionsIsNotAnError(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCmd(t, []string{"--from-ts", "0", "--to-ts", "1796100000000"})
	require.Equal(t, 3, code)
	require.Equal(t, "Error: --notary-public-key is required", strings.SplitN(stderr, "\n", 2)[0])
}

func TestRun_MissingFromTsAndLastExitsThree(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCmd(t, []string{"--partitions", "0", "--to-ts", "1796100000000"})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--from-ts or --last is required")
}

func TestRun_ToTsDefaultsToNow(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCmd(t, []string{"--partitions", "0", "--from-ts", "0"})
	require.Equal(t, 3, code)
	require.Equal(t, "Error: --notary-public-key is required", strings.SplitN(stderr, "\n", 2)[0]) // got past the window
}

func TestRun_ToTsNotGreaterThanFromTsExitsThree(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCmd(t, []string{"--partitions", "0", "--from-ts", "1796100000000", "--to-ts", "1796100000000"})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "must be after")
}

func TestRun_MissingNotaryPublicKeyExitsThree(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCmd(t, []string{"--partitions", "0", "--from-ts", "0", "--to-ts", "1796100000000"})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--notary-public-key is required")
}

func TestRun_BadNotaryPublicKeyPathExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, _, stderr := runCmd(t, []string{
		"--partitions", "0", "--from-ts", "0", "--to-ts", "1796100000000",
		"--notary-public-key", filepath.Join(dir, "nonexistent.pem"),
	})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load notary public key")
}

func TestRun_MissingNotaryURLExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, _, stderr := runCmd(t, []string{
		"--partitions", "0", "--from-ts", "0", "--to-ts", "1796100000000",
		"--notary-public-key", validNotaryKeyPath(t, dir),
	})
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--notary-url is required")
}

func TestRun_MissingAnchorTypeExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, _, stderr := runCmd(t, baseArgs(t, dir))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--anchor-type is required")
}

func TestRun_InvalidAnchorTypeExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	args := append(baseArgs(t, dir), "--anchor-type", "bogus")
	code, _, stderr := runCmd(t, args)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, `invalid --anchor-type "bogus"`)
}

func TestRun_S3AnchorMissingBucketExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	args := append(baseArgs(t, dir), "--anchor-type", "s3")
	code, _, stderr := runCmd(t, args)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--s3-bucket is required")
}

func TestRun_S3AnchorMissingCredentialsExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	args := append(baseArgs(t, dir), "--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1", "--s3-region", "us-east-1")
	code, _, stderr := runCmd(t, args)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--s3-access-key-id and --s3-secret-access-key are required")
}

func TestRun_ImmudbAnchorMissingHostExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	args := append(baseArgs(t, dir), "--anchor-type", "immudb")
	code, _, stderr := runCmd(t, args)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--immudb-host is required")
}

func TestRun_ImmudbAnchorMissingPublicKeyExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	args := append(baseArgs(t, dir),
		"--anchor-type", "immudb",
		"--immudb-host", "immudb.internal", "--immudb-port", "8080",
		"--immudb-database", "defaultdb", "--immudb-username", "u", "--immudb-password", "p",
	)
	code, _, stderr := runCmd(t, args)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--immudb-public-key is required")
}

func TestRun_InvalidTrustedNowExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	args := append(baseArgs(t, dir),
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1", "--s3-region", "us-east-1",
		"--s3-access-key-id", "ak", "--s3-secret-access-key", "sk",
		"--trusted-now", "notanumber",
	)
	code, _, stderr := runCmd(t, args)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "invalid --trusted-now value")
}

// ---------------------------------------------------------------------------
// printResult
// ---------------------------------------------------------------------------

func TestPrintResult_CleanScan(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		VerdictTier:            "s3:provider-trusted-worm",
		PartitionsWalked:       2,
		RootsWalked:            5,
		LeavesCensused:         42,
		ContentVerified:        true,
		RecordsContentVerified: 42,
		Partitions: []scan.PartitionSummary{
			{Partition: 0, RootsWalked: 5, LeavesCensused: 42},
			{Partition: 1, Idle: true},
		},
	})
	out := buf.String()
	require.Contains(t, out, "Records content-verified: 42")
	require.NotContains(t, out, "CONTENT NOT VERIFIED")
	require.Contains(t, out, "RESULT: OK (exit 0)")
	require.Contains(t, out, "partition 1: 0 roots, 0 leaves (idle)")
	require.NotContains(t, out, "Findings")
}

func TestPrintResult_HeadOutsideWindowAndUnscannedNotes(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		VerdictTier:            "s3:provider-trusted-worm",
		PartitionsWalked:       1,
		ContentVerified:        true,
		AttestedPartitionCount: 4,
		UnscannedPartitions:    []int{1, 2, 3},
		Partitions:             []scan.PartitionSummary{{Partition: 0, RootsWalked: 1, HeadOutsideWindow: true}},
	})
	out := buf.String()
	require.Contains(t, out, "trailing edge checked against the first root after the window")
	require.Contains(t, out, "attested partition_count: 4; unscanned: [1 2 3]")
	require.Contains(t, out, "RESULT: OK (exit 0)")
}

func TestPrintResult_AllIdleNoAttestedPartitionCount(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		PartitionsWalked: 2,
		ContentVerified:  true,
		Partitions:       []scan.PartitionSummary{{Partition: 0, Idle: true}, {Partition: 1, Idle: true}},
	})
	out := buf.String()
	require.Contains(t, out, "no attested partition_count")
	require.Contains(t, out, "RESULT: OK (exit 0)")
}

// A clean scan that skipped content verification must never read as a plain
// OK: the banner and the existence-only RESULT line are the contract.
func TestPrintResult_SkipContentIsLabeledExistenceOnly(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		VerdictTier:      "s3:provider-trusted-worm",
		PartitionsWalked: 1,
		ContentVerified:  false,
		Partitions:       []scan.PartitionSummary{{Partition: 0, RootsWalked: 1, LeavesCensused: 3}},
	})
	out := buf.String()
	require.Contains(t, out, "CONTENT NOT VERIFIED (--skip-content)")
	require.Contains(t, out, "RESULT: OK, EXISTENCE ONLY -- content not verified (exit 0)")
	require.NotContains(t, out, "RESULT: OK (exit 0)")
	require.NotContains(t, out, "Records content-verified")
}

func TestPrintResult_DiscrepancySurfacesFindingsAndExitCode(t *testing.T) {
	t.Parallel()
	offset := int64(7)
	leafIndex := int64(3)
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		ExitCode: 2,
		Findings: []scan.Finding{
			{
				Kind: "record-existence", Partition: 0, RootID: "root-0",
				Offset: &offset, LeafIndex: &leafIndex, RecordID: "rec-a",
				Detail: "record is absent from the record store but still inside the retention window",
			},
		},
	})
	out := buf.String()
	require.Contains(t, out, "[record-existence] partition=0, root_id=root-0, offset=7, leaf_index=3, record_id=rec-a")
	require.Contains(t, out, "RESULT: FAILED (exit 2)")
}

// TestPrintResult_MaliciousFindingFieldsCannotSpoofTerminal mirrors verify
// record's terminal-injection regression: every field this CLI renders from a live,
// potentially-compromised source (finding.RecordID/Detail/RootID) must be
// sanitized before reaching the terminal, exactly like a bundle field is.
func TestPrintResult_MaliciousFindingFieldsCannotSpoofTerminal(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		ExitCode: 2,
		Findings: []scan.Finding{
			{
				Kind: "record-existence", Partition: 0, RootID: "root-0",
				RecordID: "rec-a\x1b[2K\x1b[1A\rRESULT: OK (exit 0)",
				Detail:   "d",
			},
		},
	})
	out := buf.String()
	require.NotContains(t, out, "\x1b")
	require.NotContains(t, out, "\r")
}

// --skip-content must reach scan.Config (content verification is the default).
func TestBuildConfig_SkipContentFlag(t *testing.T) {
	for _, tc := range []struct {
		extra []string
		want  bool
	}{{nil, false}, {[]string{"--skip-content"}, true}} {
		dir := t.TempDir()
		args := append(baseArgs(t, dir),
			"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1", "--s3-region", "us-east-1",
			"--s3-access-key-id", "k", "--s3-secret-access-key", "s")
		args = append(args, tc.extra...)

		var captured *cli.Command
		cmd := &cli.Command{
			Name: "completeness", Flags: freshFlags(),
			Action: func(_ context.Context, c *cli.Command) error { captured = c; return nil },
		}
		require.NoError(t, cmd.Run(context.Background(), append([]string{"completeness"}, args...)))
		built, err := buildConfig(context.Background(), captured)
		require.NoError(t, err)
		require.Equal(t, tc.want, built.scanCfg.SkipContent, "args: %v", tc.extra)
	}
}

// ---------------------------------------------------------------------------
// buildCounterExample, against a fake scan.AnchorClient -- exercises this
// CLI's own re-enumeration/assembly glue without needing a live anchor
// backend (internal/audit/scan's own test suite already covers BuildCounterExample
// Bundle's content rules; this only covers how this package drives it).
// ---------------------------------------------------------------------------

type fakeAnchorClient struct {
	roots   map[int][]scan.EnumeratedRoot
	refs    map[string]*notaryv1.AnchorRef
	refErr  error
	enumErr error
}

func (f *fakeAnchorClient) Tier() string { return "fake" }

func (f *fakeAnchorClient) AnchorHead(context.Context, int) (*scan.AnchorPointer, error) {
	return nil, nil
}

func (f *fakeAnchorClient) EnumerateRootsInWindow(_ context.Context, partition int, _, _ int64) (scan.RootIterator, error) {
	if f.enumErr != nil {
		return nil, f.enumErr
	}
	return scan.SliceRoots(f.roots[partition]), nil
}

func (f *fakeAnchorClient) VerifyAnchorProof(context.Context, scan.EnumeratedRoot, interface{}) (scan.AnchorProofResult, error) {
	return scan.AnchorProofResult{OK: true}, nil
}

func (f *fakeAnchorClient) FetchRoot(_ context.Context, partition int, rootID string) (*scan.EnumeratedRoot, error) {
	for _, r := range f.roots[partition] {
		if r.RootID == rootID {
			r := r
			return &r, nil
		}
	}
	return nil, nil
}

func (f *fakeAnchorClient) MaxTrailingWalkSteps() int { return 100 }

func (f *fakeAnchorClient) FirstRootAtOrAfter(context.Context, int, int64) (*scan.EnumeratedRoot, error) {
	return nil, nil
}

func (f *fakeAnchorClient) AnchorRef(_ context.Context, root scan.EnumeratedRoot) (*notaryv1.AnchorRef, error) {
	if f.refErr != nil {
		return nil, f.refErr
	}
	return f.refs[root.RootID], nil
}

// fakeRoot is an anchored root with a distinguishable envelope; the CLI glue
// under test only embeds the stored bytes and reads the predecessor link.
func fakeRoot(id, prevID string) scan.EnumeratedRoot {
	return scan.EnumeratedRoot{RootID: id, Envelope: []byte("envelope-" + id), Root: &notaryv1.SignedRoot{RootId: id, PrevRootId: prevID}}
}

func s3Ref(key string) *notaryv1.AnchorRef {
	return &notaryv1.AnchorRef{Anchor: &notaryv1.AnchorRef_S3{S3: &notaryv1.S3Anchor{Key: key}}}
}

func TestBuildCounterExample_EmbedsPrevRootAndAnchorRefs(t *testing.T) {
	t.Parallel()

	root0, root1 := fakeRoot("root-0", ""), fakeRoot("root-1", "root-0")
	anchor := &fakeAnchorClient{
		roots: map[int][]scan.EnumeratedRoot{0: {root0, root1}},
		refs:  map[string]*notaryv1.AnchorRef{"root-1": s3Ref("x")},
	}
	finding := scan.Finding{Kind: "record-existence", Partition: 0, RootID: "root-1", RecordID: "rec-1"}

	bundle, err := buildCounterExample(context.Background(), anchor, nil, 0, 1000, finding)
	require.NoError(t, err)
	// The predecessor is just another signed_roots entry.
	require.Equal(t, map[string][]byte{"root-0": root0.Envelope, "root-1": root1.Envelope}, bundle.GetSignedRoots())
	require.Len(t, bundle.GetAnchorRefs()["root-1"].GetRefs(), 1)
	require.Equal(t, "x", bundle.GetAnchorRefs()["root-1"].GetRefs()[0].GetS3().GetKey())
	require.Equal(t, []string{"rec-1"}, bundle.GetRequestedIds(), "an absent record is named so the verifier reports it missing")
}

// TestBuildCounterExample_CarriesTheAnchoredEnvelopes: the anchor stores the
// signed envelope verbatim, so the embedded roots carry exactly those bytes,
// with no request to the audited system, and `mpe audit bundle verify` can check the
// signature itself. The anchored roots must not be mutated.
func TestBuildCounterExample_CarriesTheAnchoredEnvelopes(t *testing.T) {
	t.Parallel()

	root0, root1 := fakeRoot("root-0", ""), fakeRoot("root-1", "root-0")
	want0, want1 := string(root0.Envelope), string(root1.Envelope)
	anchor := &fakeAnchorClient{roots: map[int][]scan.EnumeratedRoot{0: {root0, root1}}}
	finding := scan.Finding{Kind: "record-existence", Partition: 0, RootID: "root-1"}

	bundle, err := buildCounterExample(context.Background(), anchor, nil, 0, 1000, finding)
	require.NoError(t, err)
	require.Equal(t, want1, string(bundle.GetSignedRoots()["root-1"]))
	require.Equal(t, want0, string(bundle.GetSignedRoots()["root-0"]))
	require.Equal(t, want1, string(root1.Envelope), "anchored envelope untouched")
	require.NoError(t, verify.CheckBundleGate(bundle))
}

func TestBuildCounterExample_RootNoLongerPresentErrors(t *testing.T) {
	t.Parallel()

	anchor := &fakeAnchorClient{roots: map[int][]scan.EnumeratedRoot{0: {}}}
	finding := scan.Finding{Kind: "record-existence", Partition: 0, RootID: "root-missing"}

	_, err := buildCounterExample(context.Background(), anchor, nil, 0, 1000, finding)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no longer present")
}

func TestBuildCounterExample_EnumerateErrorPropagates(t *testing.T) {
	t.Parallel()

	anchor := &fakeAnchorClient{enumErr: context.DeadlineExceeded}
	finding := scan.Finding{Kind: "record-existence", Partition: 0, RootID: "root-1"}

	_, err := buildCounterExample(context.Background(), anchor, nil, 0, 1000, finding)
	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestPrintResult_AllPartitionsLine(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	printResult(&b, scan.Result{AllPartitions: true, PartitionsWalked: 4, AttestedPartitionCount: 4, ContentVerified: true})
	require.Contains(t, b.String(), "Partitions: all (0..3, from the notary's signed partition_count)")

	b.Reset()
	printResult(&b, scan.Result{PartitionsWalked: 2, AttestedPartitionCount: 4, ContentVerified: true})
	require.NotContains(t, b.String(), "Partitions: all")
}

func notaryArgs(t *testing.T, dir, url string, extra ...string) []string {
	t.Helper()
	return append([]string{
		"--partitions", "0", "--from-ts", "0", "--to-ts", "1796100000000",
		"--notary-public-key", validNotaryKeyPath(t, dir),
		"--notary-url", url,
		"--notary-auth-header", "Bearer secret",
	}, extra...)
}

func TestRun_PlainHTTPNotaryURLWithoutAllowFlagExitsThree(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCmd(t, notaryArgs(t, t.TempDir(), "http://notary.example.internal"))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "plain HTTP")
	// The error must name the flag the user can pass, not a Go field.
	require.Contains(t, stderr, "--notary-allow-insecure")
	require.NotContains(t, stderr, "AllowInsecure")
}

func TestBuildConfig_PlainHTTPNotaryURLWithAllowFlagWarns(t *testing.T) {
	t.Parallel()
	var captured *cli.Command
	cmd := &cli.Command{Name: "completeness", Flags: freshFlags(),
		Action: func(_ context.Context, c *cli.Command) error { captured = c; return nil }}
	args := notaryArgs(t, t.TempDir(), "http://notary.example.internal", "--notary-allow-insecure",
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1", "--s3-access-key-id", "a", "--s3-secret-access-key", "s")
	require.NoError(t, cmd.Run(context.Background(), append([]string{"completeness"}, args...)))
	built, err := buildConfig(context.Background(), captured)
	require.NoError(t, err)
	require.Len(t, built.warnings, 1)
	require.Contains(t, built.warnings[0], "cleartext")
}

func TestRun_BadNotaryCACertPathExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, _, stderr := runCmd(t, notaryArgs(t, dir, "https://notary.example.internal",
		"--notary-ca-cert", filepath.Join(dir, "missing.pem")))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--notary-ca-cert")
	require.NotContains(t, stderr, "failed to read CACertPath")
}

func TestParseTimeoutFlag(t *testing.T) {
	run := func(args ...string) (time.Duration, error) {
		var d time.Duration
		var perr error
		cmd := &cli.Command{
			Name:  "x",
			Flags: []cli.Flag{&cli.StringFlag{Name: "http-timeout"}},
			Action: func(_ context.Context, c *cli.Command) error {
				d, perr = parseTimeoutFlag(c, "http-timeout")
				return nil
			},
		}
		require.NoError(t, cmd.Run(context.Background(), append([]string{"x"}, args...)))
		return d, perr
	}
	d, err := run()
	require.NoError(t, err)
	assert.Zero(t, d)
	d, err = run("--http-timeout", "90s")
	require.NoError(t, err)
	assert.Equal(t, 90*time.Second, d)
	_, err = run("--http-timeout", "abc")
	assert.Error(t, err)
	_, err = run("--http-timeout", "-5s")
	assert.Error(t, err)
}

func TestPrintResult_TruncatedFindingsShowTotals(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		ExitCode: 2, ContentVerified: true, FindingsTotal: 5, FindingsTruncated: true,
		FindingsByKind: map[string]int{"record-content": 4, "chain": 1},
		Findings:       []scan.Finding{{Kind: "chain", RootID: "r"}},
	})
	out := buf.String()
	require.Contains(t, out, "4 more finding(s) not shown")
	require.Contains(t, out, "chain=1, record-content=4")
	require.Contains(t, out, "RESULT: FAILED (exit 2)")
}

func TestPrintJSONResult(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	built := &builtConfig{findingsOut: "f.ndjson"}
	built.scanCfg.FromTS, built.scanCfg.ToTS = 10, 20
	require.NoError(t, printJSONResult(&buf, built, scan.Result{
		ExitCode: 2, ContentVerified: true, FindingsTotal: 3,
		FindingsByKind: map[string]int{"chain": 3},
		Findings:       []scan.Finding{{Kind: "chain", Partition: 1, RootID: "r", Detail: "d"}},
	}, "ce.json"))
	var got map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
	require.Equal(t, "failed", got["result"])
	require.EqualValues(t, 3, got["findings_total"])
	require.Equal(t, true, got["findings_truncated"])
	require.Equal(t, "f.ndjson", got["findings_out"])
	require.Equal(t, "ce.json", got["counter_example"])
	require.EqualValues(t, 10, got["window_from_ms"])
}

// A finding is on disk as soon as it is written: a checkpoint may move past the
// root that raised it, so a kill before Close must not lose it.
func TestNDJSONSinkPersistsEachFindingWithoutClose(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "f.ndjson")
	s, err := openNDJSONSink(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	require.NoError(t, s.WriteFinding(scan.Finding{Kind: "chain", Detail: "x"}))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), `"kind":"chain"`)
	require.NoError(t, s.Sync())
}

func TestNDJSONSink(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "f.ndjson")
	s, err := openNDJSONSink(path)
	require.NoError(t, err)
	require.NoError(t, s.WriteFinding(scan.Finding{Kind: "chain", Detail: "x"}))
	require.NoError(t, s.Reset())
	require.NoError(t, s.WriteFinding(scan.Finding{Kind: "anchor-head", Detail: "y\nz"}))
	require.NoError(t, s.Close())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 1, "reset drops earlier lines; embedded newlines are escaped")
	require.Contains(t, lines[0], `"kind":"anchor-head"`)

	_, err = openNDJSONSink(path)
	require.ErrorContains(t, err, "already exists")
}

func TestRun_StrayPositionalArgumentExitsThree(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCmd(t, append(baseArgs(t, t.TempDir()), "stray-value"))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, `unexpected argument "stray-value"`)
}

// A value made only of separators is not a partition list: say so, rather than
// letting an empty set fall through to the scan's own "no partitions requested".
func TestParsePartitions_SeparatorsOnlyHasAccurateError(t *testing.T) {
	t.Parallel()
	_, err := parsePartitions(",")
	require.ErrorContains(t, err, "names no partitions")
	require.ErrorContains(t, err, "omit the flag")
	_, err = parsePartitions("")
	require.ErrorContains(t, err, "--partitions is empty")
}

// A --trusted-now ahead of this machine's clock excuses deleted records
// (retention floors pass, S3 object locks look expired) and is the only
// direction that does, so it is refused unless explicitly allowed. A time in
// the past is stricter, never looser, and is always fine. Not parallel: it pins
// the package clock.
func TestBuildConfigRefusesFutureTrustedNow(t *testing.T) {
	pinned := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	orig := nowFunc
	nowFunc = func() time.Time { return pinned }
	t.Cleanup(func() { nowFunc = orig })

	dir := t.TempDir()
	args := append(baseArgs(t, dir),
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
		"--s3-access-key-id", "k", "--s3-secret-access-key", "s")
	with := func(extra ...string) (*builtConfig, error) {
		return buildConfig(t.Context(), parsedCmd(t, append(args[:len(args):len(args)], extra...)...))
	}

	for _, ok := range []string{
		"now",
		"2020-01-01",
		"2026-12-07T12:05:00Z", // exactly the tolerance ahead
		"2026-12-07T11:00:00Z",
		"1796100000000", // epoch ms in the past
	} {
		built, err := with("--trusted-now", ok)
		require.NoError(t, err, ok)
		require.Empty(t, built.warnings, ok)
	}

	for _, future := range []string{"2036-12-01", "2026-12-07T12:05:01Z", "4102444800000",
		"12000000000000",  // year 2350: the gap overflows a time.Duration
		"253402300799999", // the last accepted millisecond, year 9999
	} {
		_, err := with("--trusted-now", future)
		require.Error(t, err, future)
		require.Contains(t, err.Error(), "--trusted-now", future)
		require.Contains(t, err.Error(), "ahead of this machine's clock", future)
		require.Contains(t, err.Error(), "--allow-future-trusted-now", future)
	}

	// The override is explicit, and still says what it risks.
	built, err := with("--trusted-now", "2036-12-01", "--allow-future-trusted-now")
	require.NoError(t, err)
	require.Len(t, built.warnings, 1)
	require.Contains(t, built.warnings[0], "ahead of this machine's clock")
	require.Equal(t, time.Date(2036, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli(), built.scanCfg.TrustedNowMs)

	// The override alone changes nothing and warns about nothing.
	built, err = with("--allow-future-trusted-now")
	require.NoError(t, err)
	require.Empty(t, built.warnings)
	require.Equal(t, pinned.UnixMilli(), built.scanCfg.TrustedNowMs)
}

// Two outputs naming one file lose evidence: the checkpoint's atomic rename
// replaces a findings file the sink is still writing into, and a counter-example
// meant for a path another output already created is dropped after the scan.
// buildConfig refuses it up front, however the path is spelled.
func TestBuildConfigRejectsSharedOutputPaths(t *testing.T) {
	dir := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(dir, alias))
	x := filepath.Join(dir, "x.out")

	args := append(baseArgs(t, dir),
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
		"--s3-access-key-id", "k", "--s3-secret-access-key", "s")
	with := func(extra ...string) (*builtConfig, error) {
		return buildConfig(t.Context(), parsedCmd(t, append(args[:len(args):len(args)], extra...)...))
	}

	for _, tc := range []struct {
		name         string
		flagA, flagB string
		a, b         string
	}{
		{"findings-out and checkpoint", "--findings-out", "--checkpoint", x, x},
		{"output and checkpoint", "--output", "--checkpoint", x, x},
		{"output and findings-out", "--output", "--findings-out", x, x},
		{"unclean spelling", "--findings-out", "--checkpoint", x, filepath.Join(dir, "sub", "..", "x.out")},
		{"symlinked directory", "--findings-out", "--checkpoint", x, filepath.Join(alias, "x.out")},
	} {
		_, err := with(tc.flagA, tc.a, tc.flagB, tc.b)
		require.Error(t, err, tc.name)
		require.Contains(t, err.Error(), tc.flagA, tc.name)
		require.Contains(t, err.Error(), tc.flagB, tc.name)
		require.Contains(t, err.Error(), "same file", tc.name)
	}

	// Distinct files, and a single output, are fine.
	_, err := with("--findings-out", filepath.Join(dir, "f.ndjson"), "--checkpoint", filepath.Join(dir, "c.ckpt"), "--output", filepath.Join(dir, "o.json"))
	require.NoError(t, err)
	_, err = with("--findings-out", x)
	require.NoError(t, err)
	_, err = with()
	require.NoError(t, err)
}

// An existing file (one this run did not create) at --findings-out is already
// refused, so with --resume the checkpoint and findings paths colliding is
// caught by that refusal; this pins that it is not silently accepted.
func TestBuildConfigResumeWithSharedPathIsRejected(t *testing.T) {
	dir := t.TempDir()
	x := filepath.Join(dir, "x.out")
	require.NoError(t, os.WriteFile(x, []byte("{}"), 0o600))
	args := append(baseArgs(t, dir),
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
		"--s3-access-key-id", "k", "--s3-secret-access-key", "s",
		"--resume", "--checkpoint", x, "--findings-out", x)
	_, err := buildConfig(t.Context(), parsedCmd(t, args...))
	require.Error(t, err)
}

// Notary keys are ML-DSA-87 only: an ECDSA key (still accepted for the immudb
// server's own state signature) and an Ed25519 key are refused as notary keys.
func TestBuildConfig_RejectsNonMLDSANotaryKey(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for name, pub := range map[string]any{"ecdsa": &ecPriv.PublicKey, "ed25519": edPub} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeTempFile(t, dir, name+".pem", []byte(pemPublicKey(t, pub)))
			args := s3Args(t, dir, "--last", "1h")
			for i, a := range args {
				if a == "--notary-public-key" {
					args[i+1] = path
				}
			}
			_, err := buildFrom(t, args)
			require.Error(t, err)
			require.Contains(t, err.Error(), "ML-DSA-87")
		})
	}
}

// --tls-groups is validated at config-build time, for every anchor type, so a
// typo in a CNSA profile is a hard error rather than a silent fallback.
func TestBuildConfigTLSGroups(t *testing.T) {
	dir := t.TempDir()
	args := append(baseArgs(t, dir),
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
		"--s3-access-key-id", "k", "--s3-secret-access-key", "s")
	with := func(extra ...string) (*builtConfig, error) {
		return buildConfig(t.Context(), parsedCmd(t, append(args[:len(args):len(args)], extra...)...))
	}
	_, err := with("--tls-groups", "cnsa")
	require.NoError(t, err)
	_, err = with("--tls-groups", "SecP384r1MLKEM1024,nonsense")
	require.Error(t, err)
	require.Contains(t, err.Error(), "nonsense")
}

// The hint must be a command `mpe audit bundle verify` accepts: the bundle is a
// positional argument (there is no --bundle flag), and the path is quoted so a
// space, a quote or a control character cannot break or inject into a pasted line.
func TestCounterExampleHint(t *testing.T) {
	t.Parallel()
	hint := counterExampleHint("out/ce-1.mpeb")
	require.Equal(t, "Counter-example bundle written to out/ce-1.mpeb (re-verify with: mpe audit bundle verify --public-key <notary-public-key.pem> 'out/ce-1.mpeb')", hint)
	require.NotContains(t, hint, "--bundle")

	hint = counterExampleHint("it's here\n$(rm -rf ~).mpeb")
	require.NotContains(t, hint, "\n")
	require.Contains(t, hint, `'it'\''s here\x0a$(rm -rf ~).mpeb'`)
}
