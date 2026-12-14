//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"

	"github.com/manetu/policyengine/internal/audit/scan"
)

// ---------------------------------------------------------------------------
// Execute (drives the real action in a re-executed test binary, since it exits)
// ---------------------------------------------------------------------------

const execChildEnv = "MPE_COMPLETENESS_EXEC_CHILD"

func TestExecuteChild(t *testing.T) {
	if os.Getenv(execChildEnv) == "" {
		t.Skip("helper for the subprocess tests")
	}
	args := []string{"completeness"}
	for i, a := range os.Args {
		if a == "--" {
			args = append(args, os.Args[i+1:]...)
			break
		}
	}
	cmd := &cli.Command{Name: "completeness", Flags: freshFlags(), Action: Execute}
	_ = cmd.Run(context.Background(), args)
	os.Exit(99) // Execute must have exited
}

func TestExecute_ExitsWithRunCode(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^TestExecuteChild$", "--", "--bogus-extra") // #nosec G204 -- re-executes this test binary
	cmd.Env = append(os.Environ(), execChildEnv+"=1")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	// An unknown flag is rejected by the CLI before the action; use a missing
	// required flag instead so Execute itself runs and exits 3.
	_ = err
	cmd = exec.Command(exe, "-test.run=^TestExecuteChild$", "--", "--format", "text") // #nosec G204 -- re-executes this test binary
	cmd.Env = append(os.Environ(), execChildEnv+"=1")
	out.Reset()
	errb.Reset()
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	ee, ok := err.(*exec.ExitError)
	require.True(t, ok, "expected a non-zero exit, got %v", err)
	require.Equal(t, 3, ee.ExitCode(), errb.String())
	require.Contains(t, errb.String(), "Error:")
}

// ---------------------------------------------------------------------------
// countingSink.Sync
// ---------------------------------------------------------------------------

type syncSink struct {
	failingSink
	synced int
	err    error
}

func (s *syncSink) Sync() error { s.synced++; return s.err }

func TestCountingSinkSync(t *testing.T) {
	t.Parallel()
	// An inner sink that cannot sync is a no-op.
	require.NoError(t, (&countingSink{inner: &failingSink{}}).Sync())
	// One that can has Sync forwarded, error included.
	inner := &syncSink{}
	require.NoError(t, (&countingSink{inner: inner}).Sync())
	require.Equal(t, 1, inner.synced)
	inner.err = os.ErrClosed
	require.ErrorIs(t, (&countingSink{inner: inner}).Sync(), os.ErrClosed)
}

func TestCountingSinkResetClearsCountAndError(t *testing.T) {
	t.Parallel()
	c := &countingSink{inner: &failingSink{}, n: 3, err: os.ErrClosed}
	require.NoError(t, c.Reset())
	require.Zero(t, c.n)
	require.NoError(t, c.err)
}

// ---------------------------------------------------------------------------
// findings_out.go
// ---------------------------------------------------------------------------

func TestNDJSONSinkErrorPaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	_, err := openNDJSONSink(filepath.Join(dir, "missing-dir", "f.ndjson"))
	require.ErrorContains(t, err, "--findings-out")

	path := filepath.Join(dir, "f.ndjson")
	s, err := openNDJSONSink(path)
	require.NoError(t, err)
	require.NoError(t, s.WriteFinding(scan.Finding{Kind: "k"}))
	require.NoError(t, s.Sync())
	require.NoError(t, s.Reset())
	st, err := os.Stat(path)
	require.NoError(t, err)
	require.Zero(t, st.Size())
	require.NoError(t, s.Close())

	// Everything on a closed file fails.
	require.Error(t, s.WriteFinding(scan.Finding{Kind: "k"}))
	require.Error(t, s.Sync())
	require.Error(t, s.Reset())
	require.ErrorContains(t, s.Close(), path)
}

// ---------------------------------------------------------------------------
// reserved_output.go
// ---------------------------------------------------------------------------

func TestReserveOutputErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	_, err := reserveOutput(filepath.Join(dir, "no-such-dir", "out.mpeb"))
	require.ErrorContains(t, err, "--output")

	empty := filepath.Join(dir, "empty.mpeb")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	_, err = reserveOutput(empty)
	require.ErrorContains(t, err, "already exists")
	require.ErrorContains(t, err, "leftover")

	full := writeTempFile(t, dir, "full.mpeb", []byte("evidence"))
	_, err = reserveOutput(full)
	require.ErrorContains(t, err, "already exists")
	require.NotContains(t, err.Error(), "leftover")
}

func TestReservedOutputWriteFailures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Lazy output whose path is already taken.
	taken := writeTempFile(t, dir, "taken.mpeb", []byte("x"))
	require.ErrorContains(t, lazyOutput(taken).Write(testBundle("r")), "already exists")

	// Lazy output created on demand.
	lazyPath := filepath.Join(dir, "lazy.mpeb")
	l := lazyOutput(lazyPath)
	require.NoError(t, l.Write(testBundle("r")))
	_, err := os.Stat(lazyPath)
	require.NoError(t, err)

	// A write to a descriptor that is not writable fails and Discard cleans up.
	path := filepath.Join(dir, "ro.mpeb")
	r, err := reserveOutput(path)
	require.NoError(t, err)
	require.NoError(t, r.f.Close())
	ro, err := os.Open(path) // #nosec G304 -- test fixture
	require.NoError(t, err)
	r.f = ro
	require.ErrorContains(t, r.Write(testBundle("r")), "write failed")
	r.Discard()
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err))
}

// ---------------------------------------------------------------------------
// progress.go helpers
// ---------------------------------------------------------------------------

func TestFmtCount(t *testing.T) {
	t.Parallel()
	require.Equal(t, "0", fmtCount(0))
	require.Equal(t, "999", fmtCount(999))
	require.Equal(t, "1.0k", fmtCount(1000))
	require.Equal(t, "12.5k", fmtCount(12500))
}

func TestTerminalWidthAndProgressModeResolution(t *testing.T) {
	t.Parallel()
	require.Zero(t, terminalWidth(&bytes.Buffer{}))

	// A regular file is an *os.File but not a terminal.
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck // test cleanup
	require.Zero(t, terminalWidth(f))

	require.Equal(t, progressPlain, resolveProgressMode(progressAuto, &bytes.Buffer{}))
	require.Equal(t, progressPlain, resolveProgressMode(progressAuto, f))
	require.Equal(t, progressTUI, resolveProgressMode(progressTUI, &bytes.Buffer{}))
	require.Equal(t, progressNone, resolveProgressMode(progressNone, &bytes.Buffer{}))
}

// ---------------------------------------------------------------------------
// Config validation failures (each exits 3 with a specific message)
// ---------------------------------------------------------------------------

func covS3Args(t *testing.T, dir string, extra ...string) []string {
	t.Helper()
	args := append(baseArgs(t, dir),
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
		"--s3-access-key-id", "id", "--s3-secret-access-key", "secret")
	return append(args, extra...)
}

func TestRun_ConfigErrorsExitThree(t *testing.T) {
	t.Parallel()
	shared := t.TempDir()
	empty := writeTempFile(t, shared, "empty", nil)
	missing := filepath.Join(shared, "missing")

	cases := []struct {
		name string
		args func(dir string) []string
		want string
	}{
		{"bad partitions", func(dir string) []string { return append(covS3Args(t, dir), "--partitions", "x") }, "partition"},
		{"resume without checkpoint", func(dir string) []string { return append(covS3Args(t, dir), "--resume") }, "--resume requires --checkpoint"},
		{"checkpoint interval without checkpoint", func(dir string) []string { return append(covS3Args(t, dir), "--checkpoint-interval", "1m") }, "--checkpoint-interval requires --checkpoint"},
		{"bad checkpoint interval", func(dir string) []string {
			return append(covS3Args(t, dir), "--checkpoint", filepath.Join(dir, "ck.json"), "--checkpoint-interval", "zzz")
		}, "checkpoint-interval"},
		{"resume of a missing checkpoint", func(dir string) []string {
			return append(covS3Args(t, dir), "--checkpoint", filepath.Join(t.TempDir(), "ck.json"), "--resume")
		}, "checkpoint"},
		{"from-ts and last", func(dir string) []string { return append(covS3Args(t, dir), "--last", "1h") }, "mutually exclusive"},
		{"bad to-ts", func(dir string) []string { return append(covS3Args(t, dir), "--to-ts", "garbage") }, "to-ts"},
		{"bad from-ts", func(dir string) []string {
			a := covS3Args(t, dir)
			a[3] = "garbage"
			return a
		}, "from-ts"},
		{"bad last", func(dir string) []string {
			return append([]string{"--last", "garbage", "--to-ts", "1796100000000"}, covS3Args(t, dir)[6:]...)
		}, "last"},
		{"notary key unreadable", func(dir string) []string { return append(covS3Args(t, dir), "--notary-public-key", missing) }, "notary public key"},
		{"bad notary auth header file", func(dir string) []string { return append(covS3Args(t, dir), "--notary-auth-header-file", missing) }, "--notary-auth-header-file"},
		{"bad http timeout", func(dir string) []string { return append(covS3Args(t, dir), "--http-timeout", "zzz") }, "http-timeout"},
		{"bad tls groups", func(dir string) []string { return append(covS3Args(t, dir), "--tls-groups", "nope") }, "nope"},
		{"bad trusted now", func(dir string) []string { return append(covS3Args(t, dir), "--trusted-now", "garbage") }, "trusted-now"},
		{"bad concurrency", func(dir string) []string { return append(covS3Args(t, dir), "--concurrency", "0") }, "concurrency"},
		{"bad root concurrency", func(dir string) []string { return append(covS3Args(t, dir), "--root-concurrency", "0") }, "root-concurrency"},
		{"bad max memory", func(dir string) []string { return append(covS3Args(t, dir), "--max-memory", "lots") }, "max-memory"},
		{"bad max memory unit", func(dir string) []string { return append(covS3Args(t, dir), "--max-memory", "5X") }, "max-memory"},
		{"max memory zero", func(dir string) []string { return append(covS3Args(t, dir), "--max-memory", "0") }, "max-memory"},
		{"max memory too large", func(dir string) []string { return append(covS3Args(t, dir), "--max-memory", "9000000000T") }, "too large"},
		{"bad max roots", func(dir string) []string { return append(covS3Args(t, dir), "--max-roots", "-1") }, "max-roots"},
		{"bad existence batch size", func(dir string) []string { return append(covS3Args(t, dir), "--record-existence-batch-size", "0") }, "record-existence-batch-size"},
		{"bad max findings", func(dir string) []string { return append(covS3Args(t, dir), "--max-findings-in-memory", "-5") }, "max-findings-in-memory"},
		{"bad format", func(dir string) []string { return append(covS3Args(t, dir), "--format", "xml") }, "invalid --format"},
		{"bad progress", func(dir string) []string { return append(covS3Args(t, dir), "--progress", "sparkle") }, "invalid --progress"},
		{"bad progress interval", func(dir string) []string { return append(covS3Args(t, dir), "--progress-interval", "zzz") }, "progress-interval"},
		{"bad max head age", func(dir string) []string { return append(covS3Args(t, dir), "--max-head-age", "zzz") }, "max-head-age"},
		{"foreign anchor flag", func(dir string) []string { return append(covS3Args(t, dir), "--immudb-host", "h") }, "immudb"},
		{"s3 secret file missing", func(dir string) []string {
			a := covS3Args(t, dir)
			return append(a[:len(a)-2], "--s3-secret-access-key-file", missing)
		}, "--s3-secret-access-key-file"},
		{"s3 session token file missing", func(dir string) []string { return append(covS3Args(t, dir), "--s3-session-token-file", missing) }, "--s3-session-token-file"},
		{"s3 empty secret file", func(dir string) []string {
			a := covS3Args(t, dir)
			return append(a[:len(a)-2], "--s3-secret-access-key-file", empty)
		}, "are required"},
		{"s3 bad tls groups", func(dir string) []string {
			return append(covS3Args(t, dir), "--s3-allow-insecure", "--tls-groups", "nope")
		}, "nope"},
		{"s3 bad ca cert", func(dir string) []string { return append(covS3Args(t, dir), "--s3-ca-cert", missing) }, "s3 anchor client"},
		{"immudb missing port", func(dir string) []string {
			return []string{"--partitions", "0", "--from-ts", "0", "--to-ts", "1796100000000", "--notary-public-key", validNotaryKeyPath(t, dir), "--notary-url", "https://n", "--anchor-type", "immudb", "--immudb-host", "h"}
		}, "--immudb-port is required"},
		{"immudb bad port", func(dir string) []string { return immudbArgs(t, dir, "--immudb-port", "70000") }, "immudb-port"},
		{"immudb missing database", func(dir string) []string { return immudbArgs(t, dir, "--immudb-database", "") }, "--immudb-database is required"},
		{"immudb missing credentials", func(dir string) []string { return immudbArgs(t, dir, "--immudb-username", "") }, "--immudb-username and --immudb-password"},
		{"immudb password file missing", func(dir string) []string {
			a := immudbArgs(t, dir, "--immudb-password", "", "--immudb-password-file", missing)
			return a
		}, "--immudb-password-file"},
		{"immudb unreadable public key", func(dir string) []string { return immudbArgs(t, dir, "--immudb-public-key", missing) }, "immudb public key"},
		{"immudb bad max anchor delay", func(dir string) []string { return immudbArgs(t, dir, "--max-anchor-delay", "zzz") }, "max-anchor-delay"},
		{"immudb bad tls groups", func(dir string) []string { return immudbArgs(t, dir, "--tls-groups", "nope") }, "nope"},
		{"immudb bad ca cert", func(dir string) []string { return immudbArgs(t, dir, "--immudb-ca-cert", missing) }, "immudb anchor client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, _, stderr := runCmd(t, tc.args(t.TempDir()))
			require.Equal(t, 3, code, stderr)
			require.Contains(t, stderr, tc.want)
		})
	}
}

func TestRun_FindingsOutAndOutputPreflight(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) { return scan.Result{}, nil })

	// An explicit --output that already exists stops the run up front.
	taken := writeTempFile(t, dir, "taken.mpeb", []byte("x"))
	code, _, stderr := runCmd(t, immudbArgs(t, dir, "--output", taken))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "already exists")

	// So does a --findings-out that already exists.
	code, _, stderr = runCmd(t, immudbArgs(t, dir, "--findings-out", taken))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--findings-out")
}

func TestBuildConfig_S3ClientAndWarnings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	secret := writeTempFile(t, dir, "secret", []byte("s3cr3t\n"))
	token := writeTempFile(t, dir, "token", []byte("tok\n"))
	a := baseArgs(t, dir)
	args := append(a, "--anchor-type", "s3", "--s3-bucket", "b", "--s3-access-key-id", "id",
		"--s3-secret-access-key-file", secret, "--s3-session-token-file", token,
		"--s3-region", "us-east-1", "--s3-path-style",
		"--max-memory", "2GiB", "--max-findings-in-memory", "0", "--format", "JSON",
		"--output", filepath.Join(dir, "o.mpeb"), "--progress", "none")
	var captured *cli.Command
	cmd := &cli.Command{Name: "c", Flags: freshFlags(), Action: func(_ context.Context, c *cli.Command) error { captured = c; return nil }}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"c"}, args...)))
	built, err := buildConfig(context.Background(), captured)
	require.NoError(t, err)
	require.Equal(t, "json", built.format)
	require.True(t, built.outputExplicit)
	require.EqualValues(t, 2<<30, built.scanCfg.MaxMemoryBytes)
	require.Equal(t, -1, built.scanCfg.MaxFindingsInMemory)
	require.NotNil(t, built.anchor)
}

func TestAnchorKeyID(t *testing.T) {
	t.Parallel()
	require.Empty(t, anchorKeyID(nil))
	require.Equal(t, "unmarshalable", anchorKeyID(struct{}{}))
	pub, _ := genKeyPair(t)
	require.Len(t, anchorKeyID(pub), 64)
}

func TestCanonicalPathResolvesDirectorySymlinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(real, 0o700))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(real, link))
	want := canonicalPath(filepath.Join(real, "f"))
	require.Equal(t, want, canonicalPath(filepath.Join(link, "f")))
	require.True(t, strings.HasSuffix(want, "f"))
}

// ---------------------------------------------------------------------------
// run(): interruption, sink-close failures, counter-example and output paths
// ---------------------------------------------------------------------------

func parseCmd(t *testing.T, args []string) *cli.Command {
	t.Helper()
	var captured *cli.Command
	cmd := &cli.Command{Name: "completeness", Flags: freshFlags(), Action: func(_ context.Context, c *cli.Command) error {
		captured = c
		return nil
	}}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"completeness"}, args...)))
	return captured
}

// closeFindingsFile closes the findings file behind the sink so the sink's own
// Close fails, as a full disk would make it.
func closeFindingsFile(t *testing.T, cfg scan.Config) {
	t.Helper()
	cs, ok := cfg.FindingSink.(*countingSink)
	require.True(t, ok)
	require.NoError(t, cs.inner.(*ndjsonSink).f.Close())
}

func TestRun_InterruptedReportsCheckpoint(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		cancel()
		return scan.Result{}, context.Canceled
	})
	ckpt := filepath.Join(dir, "ck.json")
	cmd := parseCmd(t, immudbArgs(t, dir, "--checkpoint", ckpt))
	var stdout, stderr bytes.Buffer
	require.Equal(t, 3, Run(ctx, cmd, &stdout, &stderr), stderr.String())
	require.Contains(t, stderr.String(), "Interrupted:")
	require.Regexp(t, "Checkpoint saved to|could not be written", stderr.String())
}

func TestRun_FindingsFileCloseFailures(t *testing.T) {
	dir := t.TempDir()

	// Close fails and nothing else went wrong: that failure is the error.
	withScanFn(t, func(_ context.Context, cfg scan.Config) (scan.Result, error) {
		closeFindingsFile(t, cfg)
		return scan.Result{}, nil
	})
	code, _, stderr := runCmd(t, immudbArgs(t, dir, "--findings-out", filepath.Join(dir, "a.ndjson")))
	require.Equal(t, 3, code, stderr)
	require.Contains(t, stderr, "--findings-out")

	// Close fails after a finding: it is a warning and the verdict stands.
	withScanFn(t, func(_ context.Context, cfg scan.Config) (scan.Result, error) {
		closeFindingsFile(t, cfg)
		return scan.Result{FindingsTotal: 1, ExitCode: 2}, nil
	})
	code, _, stderr = runCmd(t, immudbArgs(t, dir, "--findings-out", filepath.Join(dir, "b.ndjson")))
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stderr, "failed, so it may be incomplete")
}

func TestRun_FindingRaisedButNoResultJSON(t *testing.T) {
	dir := t.TempDir()
	withScanFn(t, func(_ context.Context, cfg scan.Config) (scan.Result, error) {
		_ = cfg.FindingSink.WriteFinding(scan.Finding{Kind: "record-existence"})
		return scan.Result{}, errors.New("scan: findings sink: disk full")
	})
	code, stdout, stderr := runCmd(t, immudbArgs(t, dir, "--format", "json", "--findings-out", filepath.Join(dir, "f.ndjson")))
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stderr, "at least 1 finding(s) were raised")
	var obj map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(stdout), &obj), stdout)
	require.Equal(t, "failed", obj["result"])
	require.EqualValues(t, 2, obj["exit_code"])
}

func TestRun_UnwritableCounterExampleIsAWarning(t *testing.T) {
	dir := t.TempDir()
	// The immudb endpoint is unreachable, so the bundle cannot be built.
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		return scan.Result{
			FindingsTotal: 1, ExitCode: 2,
			Pinpointed: &scan.Finding{Kind: "record-existence", Partition: 0, RootID: "root-1"},
		}, nil
	})
	for _, format := range []string{"text", "json"} {
		code, stdout, stderr := runCmd(t, immudbArgs(t, dir, "--format", format, "--output", filepath.Join(dir, format+".mpeb"),
			"--findings-out", filepath.Join(dir, format+".ndjson")))
		require.Equal(t, 2, code, stderr)
		require.Contains(t, stderr, "Warning:")
		require.NotContains(t, stdout, "Counter-example bundle written")
	}
}

func TestRun_TextReportNamesFindingsFile(t *testing.T) {
	dir := t.TempDir()
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		return scan.Result{FindingsTotal: 2, ExitCode: 2}, nil
	})
	path := filepath.Join(dir, "f.ndjson")
	code, stdout, stderr := runCmd(t, immudbArgs(t, dir, "--findings-out", path))
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stdout, "of 2 findings (this run's) streamed to "+path)
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestRun_JSONReportWriteFailureExitsThree(t *testing.T) {
	dir := t.TempDir()
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) { return scan.Result{}, nil })
	cmd := parseCmd(t, immudbArgs(t, dir, "--format", "json"))
	var stderr bytes.Buffer
	code := Run(context.Background(), cmd, errWriter{}, &stderr)
	require.Equal(t, 3, code, stderr.String())
}
