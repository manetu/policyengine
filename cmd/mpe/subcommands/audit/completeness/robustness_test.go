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
	"path/filepath"
	"strings"
	"testing"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

func withScanFn(t *testing.T, fn func(context.Context, scan.Config) (scan.Result, error)) {
	t.Helper()
	orig := scanFn
	scanFn = fn
	t.Cleanup(func() { scanFn = orig })
}

func immudbArgs(t *testing.T, dir string, extra ...string) []string {
	t.Helper()
	notaryKey, key := validNotaryKeyPath(t, dir), validImmudbKeyPath(t, dir)
	args := []string{
		"--partitions", "0", "--from-ts", "0", "--to-ts", "1796100000000",
		"--notary-public-key", notaryKey, "--notary-url", "https://127.0.0.1:1",
		"--anchor-type", "immudb", "--immudb-host", "127.0.0.1", "--immudb-port", "1",
		"--immudb-database", "d", "--immudb-username", "u", "--immudb-password", "p",
		"--immudb-public-key", key, "--immudb-allow-insecure", "--http-timeout", "2s",
	}
	return append(args, extra...)
}

// A panic is an internal error: exit 3 with a message on stderr, never Go's
// own exit 2 (which means "findings").
func TestRunPanicExitsThree(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), nil, &stdout, &stderr) // a nil command panics
	require.Equal(t, 3, code)
	require.Contains(t, stderr.String(), "internal error")
	require.NotContains(t, stderr.String(), "goroutine ")
	require.Empty(t, stdout.String())

	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) { panic("boom") })
	code, stdout2, stderr2 := runCmd(t, immudbArgs(t, t.TempDir(), "--format", "json"))
	require.Equal(t, 3, code)
	require.Contains(t, stderr2, "internal error")
	require.Contains(t, stderr2, "boom")
	var obj map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(stdout2), &obj), stdout2)
	require.Equal(t, "error", obj["result"])
	require.EqualValues(t, 3, obj["exit_code"])
}

// --format json on exit 3 prints a JSON error object; text prints nothing.
func TestRunJSONErrorObjectOnExitThree(t *testing.T) {
	code, stdout, stderr := runCmd(t, append(baseArgs(t, t.TempDir()), "--format", "json")) // no --anchor-type
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--anchor-type")
	var obj map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(stdout), &obj), stdout)
	require.Equal(t, "error", obj["result"])
	require.Contains(t, obj["error"], "--anchor-type")

	code, stdout, _ = runCmd(t, baseArgs(t, t.TempDir()))
	require.Equal(t, 3, code)
	require.Empty(t, stdout, "plain format is unchanged")
}

// An interrupt that raised no finding is exit 3. With --format json the error
// object says it was an interrupt, so a script can tell it from a failure.
func TestRunJSONErrorObjectSaysInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		cancel() // as Ctrl-C does
		return scan.Result{}, context.Canceled
	})

	var captured *cli.Command
	cmd := &cli.Command{
		Name:  "completeness",
		Flags: freshFlags(),
		Action: func(_ context.Context, c *cli.Command) error {
			captured = c
			return nil
		},
	}
	args := append([]string{"completeness"}, immudbArgs(t, t.TempDir(), "--format", "json")...)
	require.NoError(t, cmd.Run(context.Background(), args))

	var stdout, stderr bytes.Buffer
	code := Run(ctx, captured, &stdout, &stderr)
	require.Equal(t, 3, code, stderr.String())
	require.Contains(t, stderr.String(), "Interrupted:")
	var obj map[string]interface{}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &obj), stdout.String())
	require.Equal(t, "error", obj["result"])
	require.Contains(t, obj["error"], "interrupted: ")
}

func TestRunFarFutureTrustedNowIsRefused(t *testing.T) {
	args := immudbArgs(t, t.TempDir(), "--trusted-now", "12000000000000")
	code, _, stderr := runCmd(t, args)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "ahead of this machine's clock")

	code, _, stderr = runCmd(t, immudbArgs(t, t.TempDir(), "--trusted-now", "1796100000000000"))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "microseconds or nanoseconds")
}

// A findings sink that fails after a finding was raised must not downgrade the
// verdict: exit 2, with the sink error on stderr, even if scan returns an empty
// result alongside the error.
func TestRunSinkFailureAfterFindingKeepsExitTwo(t *testing.T) {
	dir := t.TempDir()
	withScanFn(t, func(_ context.Context, cfg scan.Config) (scan.Result, error) {
		_ = cfg.FindingSink.WriteFinding(scan.Finding{Kind: "record-existence"})
		return scan.Result{}, errors.New("scan: findings sink: disk full")
	})
	code, _, stderr := runCmd(t, immudbArgs(t, dir, "--findings-out", filepath.Join(dir, "f.ndjson"), "--output", filepath.Join(dir, "o.json")))
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stderr, "disk full")

	// No finding raised: an infrastructure error stays exit 3.
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		return scan.Result{}, errors.New("scan: boom")
	})
	code, _, _ = runCmd(t, immudbArgs(t, dir, "--findings-out", filepath.Join(dir, "g.ndjson")))
	require.Equal(t, 3, code)

	// Findings in the returned result with an error also stay exit 2 even if
	// the result's own ExitCode was not set.
	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		return scan.Result{FindingsTotal: 1}, errors.New("scan: stopped")
	})
	code, _, _ = runCmd(t, immudbArgs(t, dir))
	require.Equal(t, 2, code)
}

// The default --output is not created up front: a clean scan from a read-only
// working directory succeeds and leaves nothing behind.
func TestRunDefaultOutputIsLazy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop root")
	}
	ro := t.TempDir()
	require.NoError(t, os.Chmod(ro, 0o500))
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	old, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(ro))
	t.Cleanup(func() { _ = os.Chdir(old) })

	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		return scan.Result{ContentVerified: true}, nil
	})
	code, _, stderr := runCmd(t, immudbArgs(t, t.TempDir()))
	require.Equal(t, 0, code, stderr)
	entries, err := os.ReadDir(ro)
	require.NoError(t, err)
	require.Empty(t, entries)

	// An explicit, unwritable --output is still refused up front.
	code, _, stderr = runCmd(t, immudbArgs(t, t.TempDir(), "--output", filepath.Join(ro, "o.json")))
	require.Equal(t, 3, code)
	require.True(t, strings.Contains(stderr, "--output"), stderr)
}

// failingSink accepts failAfter findings, then fails every write: a disk that
// fills up, a file-size limit, a revoked quota.
type failingSink struct {
	failAfter int
	written   int
}

func (f *failingSink) WriteFinding(scan.Finding) error {
	if f.written >= f.failAfter {
		return errors.New("write: file too large")
	}
	f.written++
	return nil
}

func (f *failingSink) Reset() error { f.written = 0; return nil }

func TestCountingSinkKeepsFirstWriteError(t *testing.T) {
	c := &countingSink{inner: &failingSink{failAfter: 1}}
	require.NoError(t, c.WriteFinding(scan.Finding{}))
	require.NoError(t, c.err)

	err := c.WriteFinding(scan.Finding{})
	require.Error(t, err)
	require.Equal(t, 2, c.n, "a write that fails is still counted as handed to the sink")
	require.Equal(t, err, c.err)

	first := c.err
	require.Error(t, c.WriteFinding(scan.Finding{}))
	require.Equal(t, first, c.err, "the first error is kept")

	// Emptying the file makes an earlier failed write irrelevant.
	require.NoError(t, c.Reset())
	require.Zero(t, c.n)
	require.NoError(t, c.err)
}

func TestFindingsFileSummary(t *testing.T) {
	// Everything reached the file.
	require.Equal(t, "All 4 findings streamed to /f.ndjson", findingsFileSummary("/f.ndjson", 4, 4, nil))

	// A shortfall with no write error is a resumed run: earlier runs wrote the rest.
	got := findingsFileSummary("/f.ndjson", 1, 3, nil)
	require.Equal(t, "1 of 3 findings (this run's) streamed to /f.ndjson; earlier runs wrote the rest to their own findings files", got)

	// A write error means the file is incomplete, and it must never be explained
	// away as a resume, whatever the counts.
	got = findingsFileSummary("/f.ndjson", 3, 4, errors.New("write: file too large"))
	require.Contains(t, got, "INCOMPLETE")
	require.Contains(t, got, "file too large")
	require.Contains(t, got, "at most the first 3 finding(s)")
	require.NotContains(t, got, "earlier runs")
	require.NotContains(t, got, "streamed")

	got = findingsFileSummary("/f.ndjson", 4, 4, errors.New("boom"))
	require.Contains(t, got, "INCOMPLETE", "even when the counts agree, a failed write is reported")

	// Untrusted text (a path or an error) is neutralized before it reaches the terminal.
	got = findingsFileSummary("/f\x1b[2J.ndjson", 1, 1, errors.New("e\x1b[31m"))
	require.NotContains(t, got, "\x1b")
}

// A findings write that fails mid-scan is reported as an incomplete file, not as
// a resumed run.
func TestRunFailedFindingsWriteIsReportedAsIncomplete(t *testing.T) {
	dir := t.TempDir()
	withScanFn(t, func(_ context.Context, cfg scan.Config) (scan.Result, error) {
		c, ok := cfg.FindingSink.(*countingSink)
		require.True(t, ok)
		c.inner = &failingSink{failAfter: 1}
		_ = c.WriteFinding(scan.Finding{Kind: "record-content"}) // reaches the file
		_ = c.WriteFinding(scan.Finding{Kind: "record-content"}) // fails
		return scan.Result{FindingsTotal: 3}, errors.New("scan: writing findings: write: file too large")
	})
	code, stdout, stderr := runCmd(t, immudbArgs(t, dir, "--findings-out", filepath.Join(dir, "f.ndjson"), "--output", filepath.Join(dir, "o.json")))
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stderr, "writing findings")
	require.Contains(t, stdout, "INCOMPLETE")
	require.NotContains(t, stdout, "earlier runs")
}

// A shortfall with no write error is still explained as a resume.
func TestRunResumedShortfallKeepsEarlierRunsExplanation(t *testing.T) {
	dir := t.TempDir()
	withScanFn(t, func(_ context.Context, cfg scan.Config) (scan.Result, error) {
		require.NoError(t, cfg.FindingSink.WriteFinding(scan.Finding{Kind: "record-content"}))
		return scan.Result{FindingsTotal: 3, ExitCode: 2}, nil
	})
	code, stdout, stderr := runCmd(t, immudbArgs(t, dir, "--findings-out", filepath.Join(dir, "f.ndjson"), "--output", filepath.Join(dir, "o.json")))
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stdout, "1 of 3 findings (this run's) streamed")
	require.Contains(t, stdout, "earlier runs wrote the rest")
	require.NotContains(t, stdout, "INCOMPLETE")
}

// failingWriter rejects every write, as a closed pipe (EPIPE) or a full disk does.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// runCmdTo is runCmd with a caller-supplied stdout.
func runCmdTo(t *testing.T, args []string, stdout *failingWriter) (exitCode int, stderr string) {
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
	var errBuf bytes.Buffer
	code := Run(context.Background(), captured, stdout, &errBuf)
	return code, errBuf.String()
}

// A finding is always exit 2. If the JSON report then cannot be written (for
// example `| head` closes the pipe), the verdict must stay 2 rather than turn
// into the configuration error 3 a CI gate would retry. A clean scan whose
// report was not delivered still must not read as success.
func TestRunJSONReportWriteFailureKeepsFindingExitCode(t *testing.T) {
	dir := t.TempDir()
	args := immudbArgs(t, dir, "--format", "json", "--output", filepath.Join(dir, "o.json"))

	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		return scan.Result{ExitCode: 2, FindingsTotal: 1}, nil
	})
	code, stderr := runCmdTo(t, args, &failingWriter{})
	require.Equal(t, 2, code, stderr)
	require.Contains(t, stderr, "broken pipe")

	withScanFn(t, func(context.Context, scan.Config) (scan.Result, error) {
		return scan.Result{ContentVerified: true}, nil
	})
	code, stderr = runCmdTo(t, args, &failingWriter{})
	require.Equal(t, 3, code, stderr)
}
