//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package completeness implements the "mpe audit completeness" subcommand:
// a thin CLI wrapper around internal/audit/scan that runs the online,
// anchor-authoritative completeness scan directly
// against a live anchor backend (S3 or immudb) and a running
// deployment's read-only NDJSON notary proxy. Unlike "mpe audit bundle verify" --
// a deliberately offline, self-contained bundle check -- this subcommand
// dials out: it needs real anchor credentials and a reachable notary
// proxy. See docs/docs/reference/cli/audit.md for user-facing
// documentation and internal/audit/scan's package doc comment for the 8-step
// algorithm this command drives.
package completeness

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/internal/cli/verifyio"
	"github.com/urfave/cli/v3"
)

// Flags registers the mpe audit completeness subcommand's flags.
var Flags = []cli.Flag{
	&cli.StringFlag{
		Name:  "partitions",
		Usage: "Comma-separated partition indices and/or inclusive ranges to scan, e.g. \"0,2,4-6\". Default: every partition, as attested by the notary's signed roots",
	},
	&cli.StringFlag{
		Name:  "from-ts",
		Usage: "Inclusive start of the scan window: RFC 3339 (2026-12-01T09:00:00Z), a date (2026-12-01, UTC midnight), \"now\", or epoch milliseconds. Required unless --last is given",
	},
	&cli.StringFlag{
		Name:  "to-ts",
		Usage: "Exclusive end of the scan window, same formats as --from-ts (default: now)",
	},
	&cli.StringFlag{
		Name:  "last",
		Usage: "Scan this span before the window end instead of --from-ts, e.g. 90m, 24h, 7d, 2w",
	},
	&cli.StringSliceFlag{
		Name:    "notary-public-key",
		Aliases: []string{"k"},
		Usage:   "Path to PEM-encoded ML-DSA-87 notary signing public key (required). Repeat to pin a keyring (e.g. old + new key across a rotation): each anchored root and head is verified with the pinned key whose id matches its signature key_id, and a key_id matching no pinned key is a finding",
	},
	&cli.StringFlag{
		Name:  "anchor-type",
		Usage: "Anchor backend to scan directly: s3 or immudb (required)",
	},
	&cli.StringFlag{
		Name:  "immudb-public-key",
		Usage: "Path to PEM-encoded immudb server public key, the anchor's own out-of-band trust root (required when --anchor-type=immudb)",
	},
	&cli.StringFlag{
		Name:  "s3-bucket",
		Usage: "S3 bucket the anchor store writes to (required when --anchor-type=s3)",
	},
	&cli.StringFlag{
		Name:  "s3-region",
		Usage: "S3 region (required when --s3-endpoint is not set)",
	},
	&cli.StringFlag{
		Name:  "s3-endpoint",
		Usage: "S3-compatible endpoint override (e.g. MinIO); empty selects the standard AWS endpoint",
	},
	&cli.StringFlag{
		Name:  "s3-access-key-id",
		Usage: "S3 access key ID (required when --anchor-type=s3)",
	},
	&cli.StringFlag{
		Name:    "s3-secret-access-key",
		Sources: cli.EnvVars("MPE_S3_SECRET_ACCESS_KEY"),
		Usage:   "S3 secret access key (required when --anchor-type=s3 unless --s3-secret-access-key-file is given). Prefer $MPE_S3_SECRET_ACCESS_KEY or the -file variant: argv is visible to other local users",
	},
	&cli.StringFlag{
		Name:  "s3-secret-access-key-file",
		Usage: "Read the S3 secret access key from this file (trailing newline trimmed). Used when the flag and env var are unset",
	},
	&cli.StringFlag{
		Name:    "s3-session-token",
		Sources: cli.EnvVars("MPE_S3_SESSION_TOKEN"),
		Usage:   "Optional S3 session token for temporary (STS, SSO, assume-role) credentials. Prefer $MPE_S3_SESSION_TOKEN or the -file variant: argv is visible to other local users",
	},
	&cli.StringFlag{
		Name:  "s3-session-token-file",
		Usage: "Read the S3 session token from this file (trailing newline trimmed). Used when the flag and env var are unset",
	},
	&cli.BoolFlag{
		Name:  "s3-path-style",
		Usage: "Use path-style S3 addressing (required by most S3-compatible endpoints, e.g. MinIO)",
	},
	&cli.StringFlag{
		Name:  "s3-ca-cert",
		Usage: "PEM CA bundle to pin TLS trust for the S3 endpoint; empty uses the system trust store",
	},
	&cli.StringFlag{
		Name:  "tls-groups",
		Usage: "TLS key-exchange groups offered to the S3, immudb and notary endpoints: `cnsa` (SecP384r1MLKEM1024 only), `default`, or a comma-separated list of group names",
	},
	&cli.BoolFlag{
		Name:  "s3-allow-insecure",
		Usage: "Allow a plaintext http:// --s3-endpoint (development only); an attacker on the link can hide roots and forge WORM headers",
	},
	&cli.StringFlag{
		Name:  "immudb-host",
		Usage: "immudb REST gateway host (required when --anchor-type=immudb)",
	},
	&cli.StringFlag{
		Name:  "immudb-port",
		Usage: "immudb REST gateway port (required when --anchor-type=immudb)",
	},
	&cli.StringFlag{
		Name:  "immudb-database",
		Usage: "immudb database name (required when --anchor-type=immudb)",
	},
	&cli.StringFlag{
		Name:  "immudb-username",
		Usage: "immudb username (required when --anchor-type=immudb)",
	},
	&cli.StringFlag{
		Name:    "immudb-password",
		Sources: cli.EnvVars("MPE_IMMUDB_PASSWORD"),
		Usage:   "immudb password (required when --anchor-type=immudb unless --immudb-password-file is given). Prefer $MPE_IMMUDB_PASSWORD or the -file variant: argv is visible to other local users",
	},
	&cli.StringFlag{
		Name:  "immudb-password-file",
		Usage: "Read the immudb password from this file (trailing newline trimmed). Used when the flag and env var are unset",
	},
	&cli.StringFlag{
		Name:  "immudb-ca-cert",
		Usage: "PEM CA bundle to pin TLS trust for immudb; empty + --immudb-allow-insecure selects plain HTTP",
	},
	&cli.BoolFlag{
		Name:  "immudb-allow-insecure",
		Usage: "Allow a plaintext HTTP connection to immudb (development only)",
	},
	&cli.StringFlag{
		Name:  "notary-url",
		Usage: "Base URL of the deployment's read-only notary endpoints, e.g. https://notary.example.internal (required)",
	},
	&cli.StringFlag{
		Name:  "notary-ca-cert",
		Usage: "PEM CA bundle to pin TLS trust for the notary proxy; empty uses the system trust store",
	},
	&cli.BoolFlag{
		Name:  "notary-allow-insecure",
		Usage: "Allow a plaintext http:// --notary-url, sending any --notary-auth-header in cleartext (development only)",
	},
	&cli.StringFlag{
		Name:    "notary-auth-header",
		Sources: cli.EnvVars("MPE_NOTARY_AUTH_HEADER"),
		Usage:   "Authorization header value sent on every notary-proxy request, e.g. 'Bearer <token>'. Prefer $MPE_NOTARY_AUTH_HEADER or --notary-auth-header-file: argv is visible to other local users",
	},
	&cli.StringFlag{
		Name:  "notary-auth-header-file",
		Usage: "Read the notary Authorization header value from this file (trailing newline trimmed). Used when the flag and env var are unset",
	},
	&cli.StringFlag{
		Name:  "trusted-now",
		Usage: "The verifier's 'now', same formats as --from-ts (default: current time). It decides the retention floor, S3 object-lock expiry and anchor-head age. A time more than 5 minutes ahead of this machine's clock is refused unless --allow-future-trusted-now is given, because it excuses deleted records",
	},
	&cli.BoolFlag{
		Name:  "allow-future-trusted-now",
		Usage: "Accept a --trusted-now more than 5 minutes ahead of this machine's clock (for a host whose clock is known to be behind). A future time makes retention floors pass and S3 object locks look expired, so absent records are excused without a finding",
	},
	&cli.StringFlag{
		Name:  "concurrency",
		Usage: "How many partitions to scan concurrently (default: the smaller of the number of partitions and 2*GOMAXPROCS)",
	},
	&cli.StringFlag{
		Name:  "root-concurrency",
		Usage: "How many roots per partition to prefetch /leaves and record-existence for while verifying in order (default: 4; 1 disables prefetching)",
	},
	&cli.StringFlag{
		Name:  "max-memory",
		Usage: "Memory budget for notary responses held at once, e.g. 4GiB or 512MiB (default: 4GiB). The per-response size caps are derived from it and from --concurrency and --root-concurrency, so a hostile or broken notary proxy cannot make the scan allocate without bound. A response over its cap stops the scan with an error (exit 3), never a finding",
	},
	&cli.StringFlag{
		Name:  "max-roots",
		Usage: "Stop with an error if one partition has more than this many roots in the window (default: 0, unlimited)",
	},
	&cli.StringFlag{
		Name:  "max-anchor-delay",
		Usage: "Longest an immudb anchor may have been written after its root was sealed (the root's signed notary_ts_to), e.g. 24h or 7d; default 24h, at most 365d, 0 for no limit. A root anchored later, or before it was sealed, fails. The notary may anchor late after an anchor outage or when re-anchoring previously sealed roots, so raise it to cover a real outage or a re-anchoring; a longer limit lets a holder of the notary signing key backdate a root by that much. Applies to --anchor-type immudb only",
	},
	&cli.StringFlag{
		Name:  "max-head-age",
		Usage: "Longest a partition's signed head may be older than the trusted clock (its signed head_ts), e.g. 1h or 7d; default 24h, at most 365d, 0 for no limit. The notary is required to refresh every partition's signed head regularly, even for an idle partition, so an older head is a `stale-head` finding: a replayed (rolled-back) head, a notary that stopped publishing heads, or a decommissioned deployment. Raise it to cover a real outage. A rollback no older than this is not detected. With 0 the report notes that head freshness was not checked. Applies to both anchor types",
	},
	&cli.StringFlag{
		Name:  "http-timeout",
		Usage: "Per-request timeout for the notary, S3 and immudb HTTP clients, including the body read, e.g. 90s or 10m (default: 5m)",
	},
	&cli.StringFlag{
		Name:  "record-existence-batch-size",
		Usage: "How many record ids to send per record-existence request (default: 500, at most 1000, the notary proxy's per-request limit)",
	},
	&cli.BoolFlag{
		Name:  "skip-content",
		Usage: "Skip per-record content verification: only check that each sealed record exists, not that its stored bytes still hash to the anchored leaf hash. Existence is then as reported by the notary proxy, not proven, and the result is labeled existence-only. Content verification is on by default and reads every record's stored bytes in the window",
	},
	&cli.StringFlag{
		Name:  "progress",
		Usage: "Progress reporting on stderr: auto (default: tui on a terminal, plain otherwise), tui (per-partition progress, throughput, ETA, live findings), plain (a line every --progress-interval, for CI and nohup) or none",
	},
	&cli.StringFlag{
		Name:  "progress-interval",
		Usage: "How often --progress=plain logs a line, e.g. 30s or 5m (default: 10s)",
	},
	&cli.StringFlag{
		Name:  "checkpoint",
		Usage: "Periodically record, per partition, the last fully verified root (and counters) in this file, so an interrupted scan can be continued with --resume. Refuses to overwrite an existing file unless --resume is given",
	},
	&cli.BoolFlag{
		Name:  "resume",
		Usage: "Continue the scan recorded in the --checkpoint file: each partition resumes after its last verified root, once that root's chain link has been re-checked against the stored hash. The window is taken from the checkpoint unless given again (it must match); the report is labelled resumed and lists the segments",
	},
	&cli.StringFlag{
		Name:  "checkpoint-interval",
		Usage: "Minimum time between checkpoint writes, e.g. 30s or 5m (default: 30s)",
	},
	&cli.BoolFlag{
		Name:  "fail-fast",
		Usage: "Stop at the first finding instead of scanning the whole window, and exit 2. The report is then partial (\"STOPPED EARLY\"): totals are lower bounds. With --checkpoint the run is resumable from the last fully verified root. Intended for CI gates; the default scans to the end",
	},
	&cli.StringFlag{
		Name:  "findings-out",
		Usage: "Stream every finding to this file as NDJSON (one JSON object per line) as it is found, so the file is complete even when the in-memory list is capped. Refuses to overwrite an existing file",
	},
	&cli.StringFlag{
		Name:  "max-findings-in-memory",
		Usage: "Findings kept in memory for the final report (default: 1000). Beyond that only counts are kept (0 keeps none); use --findings-out for the full list. The exit code, totals and counter-example never depend on this cap",
	},
	&cli.StringFlag{
		Name:  "format",
		Usage: "Report format: text (default) or json. JSON is one object on stdout (window, totals, findings_total, findings_by_kind, a capped findings sample, findings_out, counter_example); the window line and warnings go to stderr",
	},
	&cli.StringFlag{
		Name:    "output",
		Aliases: []string{"o"},
		Usage:   "Path to write a counter-example bundle if a discrepancy is found (default: completeness-counterexample-<UTC timestamp>.mpeb, e.g. completeness-counterexample-20261202T150405Z.mpeb). Never overwrites an existing file. When given, the file is created (empty) before the scan starts, so a path that already exists or cannot be created is refused at once (exit 3) rather than after a long scan; it is removed again unless a counter-example is written into it. Only the first pinpointable finding is bundled",
	},
}

// Usage documents the subcommand's exit-code convention.
func Usage() string {
	return strings.Join([]string{
		"Runs the online, anchor-authoritative completeness scan across a notary_ts window.",
		"",
		"Usage: mpe audit completeness (--last <span> | --from-ts <time> [--to-ts <time>]) \\",
		"         --notary-public-key <key.pem> --anchor-type <s3|immudb> [anchor flags] \\",
		"         --notary-url <url> [--partitions <spec>] [options]",
		"",
		"Times are RFC 3339, a date (UTC midnight), \"now\" or epoch milliseconds; every",
		"partition is scanned unless --partitions narrows it.",
		"",
		"Long scans: add --checkpoint FILE to record progress; after an interruption,",
		"rerun the command with --resume (the window may then be omitted), and with a",
		"new --findings-out if one was used: an existing findings file is never reused.",
		"",
		"Exit codes:",
		"  0  clean scan: every enumerated root, batch, and record checked out",
		"     (with --skip-content, existence only: stored content was NOT verified)",
		"  2  one or more discrepancies found; see the pinpointed finding(s) and,",
		"     when pinpointable, the written counter-example bundle",
		"  3  configuration error, key load error, an internal error (crash), or a",
		"     scan infrastructure failure before any finding was raised (a genuine",
		"     tamper finding is always exit 2, even if the scan later fails or is",
		"     interrupted: the report is then marked ABORTED and its counts are",
		"     lower bounds)",
	}, "\n")
}

// Execute is the mpe audit completeness subcommand's cli.ActionFunc. Like
// mpe audit bundle verify, completeness signals its outcome via a process exit
// code rather than a returned error (a non-nil error from an urfave/cli
// Action always maps to exit 1 in cmd/mpe/main.go, which would collapse
// exit 2 and exit 3 into the same code); Run below holds the testable logic.
func Execute(ctx context.Context, cmd *cli.Command) error {
	// A multi-hour scan must stop cleanly on Ctrl-C or SIGTERM: Run then closes
	// the findings stream and the scan writes its checkpoint before exiting 3.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	// After the first signal, restore default handling so a second Ctrl-C
	// terminates the process if a graceful shutdown hangs. stop also cancels
	// ctx, so this goroutine ends when Run returns.
	go func() { <-ctx.Done(); stop() }()
	code := Run(ctx, cmd, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
	return nil // unreachable
}

// scanFn is the scan entry point; tests replace it.
var scanFn = scan.Scan

// errCapture passes writes through to w and remembers the first line that
// starts with "Error: " or "Interrupted: ", so a --format json run can repeat it
// in its JSON error object. An interrupt is kept labelled, so a script can tell
// it from a failure.
type errCapture struct {
	w     io.Writer
	first string
}

func (c *errCapture) Write(p []byte) (int, error) {
	if c.first == "" {
		for _, line := range strings.Split(string(p), "\n") {
			if msg, ok := strings.CutPrefix(line, "Error: "); ok {
				c.first = msg
				break
			}
			if msg, ok := strings.CutPrefix(line, "Interrupted: "); ok {
				c.first = "interrupted: " + msg
				break
			}
		}
	}
	return c.w.Write(p)
}

// countingWriter records whether anything was written.
type countingWriter struct {
	w io.Writer
	n int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += len(p)
	return c.w.Write(p)
}

// Run performs the completeness scan and returns the process exit code. It
// is separated from Execute so tests can exercise it without forking a
// subprocess to observe os.Exit. A panic in it, or in a scan worker (which the
// scan turns into an error), is an internal error: it is reported on stderr and
// mapped to exit 3, never left to Go's own exit code 2, which would read as
// "findings". With --format json, an exit 3 that
// printed nothing on stdout gets a minimal JSON error object there.
func Run(ctx context.Context, cmd *cli.Command, stdout, stderr io.Writer) (code int) {
	capture := &errCapture{w: stderr}
	out := &countingWriter{w: stdout}
	defer func() {
		if r := recover(); r != nil {
			mustFprintf(capture, "Error: internal error (the verifier crashed; this is not a verification result): %s\n", verifyio.Sanitize(fmt.Sprint(r)))
			code = verifyio.ExitUsage
		}
		if code == verifyio.ExitUsage && out.n == 0 && wantsJSON(cmd) {
			msg := capture.first
			if msg == "" {
				msg = "the command failed; see standard error"
			}
			b, _ := json.Marshal(struct {
				Result   string `json:"result"`
				ExitCode int    `json:"exit_code"`
				Error    string `json:"error"`
			}{"error", verifyio.ExitUsage, verifyio.Sanitize(msg)})
			mustFprintf(stdout, "%s\n", b)
		}
	}()
	return run(ctx, cmd, out, capture)
}

// wantsJSON reports whether --format json was requested. It never panics: it
// runs from the recovery path.
func wantsJSON(cmd *cli.Command) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return strings.EqualFold(strings.TrimSpace(cmd.String("format")), "json")
}

// countingSink counts every finding handed to the sink, including one whose
// write fails, so the verdict survives a sink error even when the scan returns
// no result.
type countingSink struct {
	inner scan.FindingSink
	n     int
	// err is the first error the inner sink returned. A shortfall between n and
	// the scan's total is a failed write, not a resume, when this is set.
	err error
}

func (c *countingSink) WriteFinding(f scan.Finding) error {
	c.n++
	err := c.inner.WriteFinding(f)
	if err != nil && c.err == nil {
		c.err = err
	}
	return err
}

// Sync forces the inner sink's findings to stable storage, if it can.
func (c *countingSink) Sync() error {
	if d, ok := c.inner.(scan.DurableFindingSink); ok {
		return d.Sync()
	}
	return nil
}

func (c *countingSink) Reset() error {
	c.n = 0
	if err := c.inner.Reset(); err != nil {
		return err
	}
	c.err = nil // the file was emptied, so an earlier failed write no longer matters
	return nil
}

func run(ctx context.Context, cmd *cli.Command, stdout, stderr io.Writer) int {
	// Everything is a flag. A stray argument usually means a flag name was
	// mistyped or a value was left without its flag; do not ignore it.
	if cmd.Args().Len() > 0 {
		mustFprintf(stderr, "Error: unexpected argument %q: this command takes only flags (see --help)\n", cmd.Args().First())
		mustFprintln(stderr, Usage())
		return 3
	}

	built, err := buildConfig(ctx, cmd)
	if err != nil {
		mustFprintf(stderr, "Error: %s\n", verifyio.Sanitize(err.Error()))
		mustFprintln(stderr, Usage())
		return 3
	}

	for _, w := range built.warnings {
		mustFprintf(stderr, "Warning: %s\n", verifyio.Sanitize(w))
	}

	// Hold the counter-example file from the start: if it cannot be created the
	// command stops now, not after the scan. It is removed again on every exit
	// that does not write a bundle into it.
	// Only an explicit -o/--output is reserved up front. The default,
	// timestamped path is created lazily (O_EXCL) if a counter-example is
	// written, so a clean scan from a read-only working directory still works.
	var reserved *reservedOutput
	if built.outputExplicit {
		reserved, err = reserveOutput(built.outputPath)
		if err != nil {
			mustFprintf(stderr, "Error: %s\n", verifyio.Sanitize(err.Error()))
			return 3
		}
	} else {
		reserved = lazyOutput(built.outputPath)
	}
	defer reserved.Discard()

	var sink *ndjsonSink
	var counter *countingSink
	if built.findingsOut != "" {
		if sink, err = openNDJSONSink(built.findingsOut); err != nil {
			mustFprintf(stderr, "Error: %s\n", verifyio.Sanitize(err.Error()))
			return 3
		}
		counter = &countingSink{inner: sink}
		built.scanCfg.FindingSink = counter
	}

	// Echo the resolved window so a result says exactly what period it covers
	// and a run can be reproduced (the end is exclusive). In JSON mode stdout
	// carries only the final object, which includes the window.
	out := &verifyio.TrackingWriter{W: stdout}
	windowLine := fmt.Sprintf("Window: %s .. %s (end exclusive)  [%d, %d) ms\n",
		formatMillis(built.scanCfg.FromTS), formatMillis(built.scanCfg.ToTS), built.scanCfg.FromTS, built.scanCfg.ToTS)
	if built.format == "json" {
		mustFprintf(stderr, "%s", windowLine)
	} else {
		mustFprintf(out, "%s", windowLine)
	}

	prog := scan.NewProgress(built.scanCfg.FromTS, built.scanCfg.ToTS)
	built.scanCfg.Progress = prog
	stopProgress := startProgress(built.progress, stderr, prog, built.progressInterval)
	result, err := scanFn(ctx, built.scanCfg)
	stopProgress() // before any further output, so the live display is gone
	if sink != nil {
		if cerr := sink.Close(); cerr != nil {
			if err == nil && result.FindingsTotal == 0 {
				err = cerr
			} else {
				// Never hide a failed flush behind the scan's own error or
				// verdict: the findings file is then known to be incomplete.
				mustFprintf(stderr, "Warning: closing %s failed, so it may be incomplete: %s\n", verifyio.Sanitize(built.findingsOut), verifyio.Sanitize(cerr.Error()))
			}
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			mustFprintf(stderr, "Interrupted: %s\n", verifyio.Sanitize(err.Error()))
			if built.checkpoint != nil {
				if werr := built.checkpoint.WriteErr(); werr != nil {
					mustFprintf(stderr, "Warning: the checkpoint at %s could not be written (%s); it holds older progress or none, so a --resume may redo work\n", verifyio.Sanitize(built.checkpoint.Path()), verifyio.Sanitize(werr.Error()))
				} else {
					mustFprintf(stderr, "Checkpoint saved to %s; continue with --resume\n", verifyio.Sanitize(built.checkpoint.Path()))
				}
			}
		} else {
			mustFprintf(stderr, "Error: %s\n", verifyio.Sanitize(err.Error()))
		}
		raised := findingsTotal(result)
		if counter != nil && counter.n > raised {
			raised = counter.n
		}
		if raised == 0 {
			return 3
		}
		// Findings were already raised: they are tamper evidence and decide the
		// verdict (exit 2) even though the scan did not finish or a sink failed.
		// Report them rather than discarding them behind an infrastructure error.
		mustFprintln(stderr, "Warning: the scan did not complete, but findings were already raised; reporting them (exit 2). Counts are lower bounds.")
		if findingsTotal(result) == 0 {
			// The scan returned no result (e.g. the findings sink failed), so
			// there is nothing to render beyond the verdict itself.
			mustFprintf(stderr, "Warning: at least %d finding(s) were raised; the result and %s are incomplete\n", raised, verifyio.Sanitize(built.findingsOut))
			if built.format == "json" {
				b, _ := json.Marshal(struct {
					Result        string `json:"result"`
					ExitCode      int    `json:"exit_code"`
					FindingsTotal int    `json:"findings_total"`
					Error         string `json:"error"`
				}{"failed", 2, raised, verifyio.Sanitize(err.Error())})
				mustFprintf(out, "%s\n", b)
			}
			return verifyio.CleanOnlyIfDelivered(2, out, stderr)
		}
		result.ExitCode = 2
	}

	counterExample := ""
	if result.Pinpointed != nil {
		if err := writeCounterExample(ctx, built, reserved, *result.Pinpointed); err != nil {
			mustFprintf(stderr, "Warning: %s\n", verifyio.Sanitize(err.Error()))
		} else {
			counterExample = built.outputPath
		}
	}

	if built.format == "json" {
		if err := printJSONResult(out, built, result, counterExample); err != nil {
			mustFprintf(stderr, "Error: %v\n", err)
			// A finding is always exit 2: failing to deliver the report must
			// not turn tamper evidence into a configuration error.
			if result.ExitCode != 0 {
				return result.ExitCode
			}
			return verifyio.ExitUsage
		}
		return verifyio.CleanOnlyIfDelivered(result.ExitCode, out, stderr)
	}

	printResult(out, result)
	if built.findingsOut != "" && result.FindingsTotal > 0 {
		var handed int
		var writeErr error
		if counter != nil {
			handed, writeErr = counter.n, counter.err
		}
		mustFprintf(out, "%s\n", findingsFileSummary(built.findingsOut, handed, result.FindingsTotal, writeErr))
	}
	if counterExample != "" {
		mustFprintf(out, "%s\n", counterExampleHint(counterExample))
	}
	return verifyio.CleanOnlyIfDelivered(result.ExitCode, out, stderr)
}

// findingsFileSummary is the line after the report that says what reached the
// --findings-out file. handed is how many findings this run gave the file
// (including one whose write failed); total is the scan's count.
//
// A write error is checked first because it is the only case where the file is
// known to be incomplete. A shortfall without one means the run was resumed:
// the total then includes findings that earlier runs wrote to their own files.
func findingsFileSummary(path string, handed, total int, writeErr error) string {
	p := verifyio.Sanitize(path)
	switch {
	case writeErr != nil:
		return fmt.Sprintf("Warning: findings file %s is INCOMPLETE: a write to it failed (%s). It holds at most the first %d finding(s) of this run (the last may be cut short); the rest of this run's findings are counted in the totals above but are missing from the file",
			p, verifyio.Sanitize(writeErr.Error()), handed)
	case handed < total:
		return fmt.Sprintf("%d of %d findings (this run's) streamed to %s; earlier runs wrote the rest to their own findings files", handed, total, p)
	default:
		return fmt.Sprintf("All %d findings streamed to %s", total, p)
	}
}

// counterExampleHint is the line that tells the auditor where the counter-example
// bundle is and how to re-verify it. The path is quoted so the command still works
// when pasted, whatever the path contains.
func counterExampleHint(path string) string {
	return fmt.Sprintf("Counter-example bundle written to %s (re-verify with: mpe audit bundle verify --public-key <notary-public-key.pem> %s)",
		verifyio.Sanitize(path), verifyio.ShellQuote(path))
}
