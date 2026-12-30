//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package bundle implements the "mpe audit bundle" subcommands: "verify", a thin
// CLI wrapper around pkg/audit/verify that offline-verifies a Manetu audit
// verification bundle (a serialized protobuf, .mpeb) against out-of-band trust
// roots, and "inspect", which decodes a bundle for reading without verifying
// it. All verification logic is in pkg/audit/verify; this package only parses
// flags, loads the pinned keys and renders the result. See
// docs/docs/reference/cli/audit.md for user
// documentation, docs/docs/reference/verification-bundle-schema.md for the
// bundle format, and docs/docs/reference/audit-integrity-spec.md for the rules
// the verifier implements.
package bundle

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/manetu/policyengine/internal/cli/timeparse"
	"github.com/manetu/policyengine/internal/cli/verifyio"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"
)

// Flags registers the mpe audit bundle verify subcommand's flags.
var Flags = []cli.Flag{
	&cli.StringFlag{
		Name:    "bundle",
		Aliases: []string{"b"},
		Usage:   "Path to the binary .mpeb bundle, as an alternative to the positional argument (give it once, not both). - or no bundle at all reads standard input",
	},
	&cli.StringSliceFlag{
		Name:    "public-key",
		Aliases: []string{"k"},
		Usage:   "Path to a PEM file of ML-DSA-87 notary signing public keys (required; ECDSA and Ed25519 notary keys are not accepted), or - to read it from standard input. The file may hold one key or a whole keyring (several concatenated PEM blocks); repeat the flag to pin more files. Pin every key the notary has used (e.g. old + new key across a rotation): each signed root is verified with the pinned key whose id matches its key_id, and a key_id matching no pinned key is exit 4 (cannot verify, possible key rotation) unless something else is wrong, which is exit 1. The signature algorithm in the bundle is informational only; it is derived from the pinned key",
	},
	&cli.StringFlag{
		Name:  "immudb-public-key",
		Usage: "Path to PEM-encoded immudb server public key (out-of-band trust root for anchor validation)",
	},
	&cli.StringFlag{
		Name:    "require-anchor",
		Aliases: []string{"a"},
		Usage:   "The anchor type (immudb or s3) that must be present and verifiable; an anchor entirely absent from the bundle, or (immudb only) present without its corresponding public-key flag, is exit 1",
	},
	&cli.StringFlag{
		Name:  "expect-immudb-database",
		Usage: "Fail (exit 1) unless the immudb anchor is for this database. The immudb signing key identifies a server, not a database, so without this an anchor for another database on the same server also verifies",
	},
	&cli.BoolFlag{
		Name:    "accept-s3-consistency-only",
		Aliases: []string{"s"},
		Usage:   "Let a required s3 anchor (--require-anchor s3 or --expect-s3-bucket) pass on consistency alone. The offline check only compares the anchor's content_digest with the digest of the bundle's own root and never contacts S3, so it cannot show the object exists: whoever builds a bundle can attach a consistent anchor to an object that was never written. Without this flag such an anchor is exit 1; confirm existence with the printed fetch command",
	},
	&cli.StringFlag{
		Name:  "expect-s3-bucket",
		Usage: "Fail (exit 1) unless the s3 anchor names this bucket; implies --require-anchor s3. The signed root does not name a bucket, so without this the anchor's bucket is whatever the bundle says",
	},
	&cli.StringFlag{
		Name:  "max-anchor-delay",
		Usage: "Longest an immudb anchor may have been written after its root was sealed (the root's signed notary_ts_to), e.g. 24h or 7d; default 24h, at most 365d, 0 for no limit. A root whose anchor transaction predates it by more than 5 minutes, or was written later than this, fails. Requires --immudb-public-key. The notary may anchor late after an anchor outage or when re-anchoring previously sealed roots, so raise it to cover a real outage or a re-anchoring; a longer limit lets a holder of the notary signing key backdate a root by that much",
	},
	&cli.StringFlag{
		Name:  "expect-record-id",
		Usage: "The record id you asked for: fail (exit 1) unless a verified record itself embeds this metadata.id. Without it, a bundle for a different genuine record also verifies",
	},
	&cli.BoolFlag{
		Name:    "require-chain",
		Aliases: []string{"c"},
		Usage:   "Fail (exit 1) when the bundled roots of a partition are not one contiguous chain: a hole between two bundled roots, or a root no bundled root links to. A bundle that only starts partway through the history stays a non-fatal caveat, so this does NOT prove the bundle reaches genesis: use 'mpe audit completeness' for that",
	},
	&cli.StringFlag{
		Name:  "trusted-now",
		Usage: "The verifier's 'now' for the retention floor: RFC 3339 with a zone, a date (UTC), 'now', or epoch milliseconds (default: current time)",
	},
}

// Usage documents the subcommand's exit-code convention.
func Usage() string {
	return strings.Join([]string{
		"Offline-verifies a Manetu audit verification bundle against out-of-band trust roots.",
		"",
		"Usage: mpe audit bundle verify --public-key <key.pem | keyring.pem | -> [--public-key <old-key.pem> ...] [--immudb-public-key <key.pem>] [--require-anchor <immudb|s3>] [--accept-s3-consistency-only] [--require-chain] [--expect-immudb-database <name>] [--expect-s3-bucket <name>] [--max-anchor-delay <span>] [--expect-record-id <id>] [--trusted-now <time>] [<bundle.mpeb> | -]",
		"       The bundle is the one positional argument, or --bundle (-b) <file>; give it once, not both.",
		"       - or no bundle reads standard input.",
		"",
		"A record is proven by recomputing its leaf hash from the verbatim record bytes",
		"in the bundle and checking its Merkle inclusion under a signed root; the root",
		"is verified against the pinned notary key. Hashing is SHA-384 by default",
		"(SHA-256 is also supported); the algorithm is signed in each root and a bundle",
		"that mixes algorithms is rejected.",
		"",
		"Anchors: an s3 anchor is only checked for consistency with the bundle's own",
		"signed root (content digest, the object key the root implies, and a",
		"version id), plus the bucket when --expect-s3-bucket is given; S3 is never",
		"contacted, so it can show the binding is present and consistent, not that the",
		"object exists in S3: whoever builds a bundle can attach a consistent anchor to",
		"an object that was never written. A REQUIRED s3 anchor (--require-anchor s3,",
		"or --expect-s3-bucket) that is only consistent is therefore exit 1 unless",
		"--accept-s3-consistency-only says you will confirm existence yourself, with the",
		"printed fetch command.",
		"",
		"Chain: the root hash-chain is checked where a root's predecessor is in the",
		"bundle. A bundle in which no link could be checked (no signed root, or every",
		"root claims to be the first) reports a CAVEAT, not OK: continuity with earlier",
		"roots is not shown.",
		"",
		"Exit codes:",
		"  0  every bundled record VERIFIED (a bundle never proves completeness)",
		"  1  tampering detected, or immudb/s3 proof invalid (immudb only when",
		"     --immudb-public-key was provided; s3 needs no key), or a",
		"     --require-anchor type is absent from the bundle or (immudb only)",
		"     present without its corresponding public-key flag, or the root",
		"     hash-chain link failed to verify, or the retention policy could not",
		"     be evaluated, or a root's key_id matches no pinned public key, or",
		"     hash algorithms are mixed in the bundle, or --require-chain was",
		"     passed and the bundled roots are not one contiguous chain, or one record id",
		"     appears with different content, or the declared requested_ids do",
		"     not match the bundled records, or --expect-record-id names a record",
		"     the bundle does not verify, or the immudb anchor is for a database",
		"     other than --expect-immudb-database, or was written outside",
		"     --max-anchor-delay of its root, or the s3 anchor names a bucket",
		"     other than --expect-s3-bucket, or a required s3 anchor is only",
		"     consistent and --accept-s3-consistency-only was not given",
		"  4  cannot verify: a signed root names a key_id that is not in the pinned",
		"     keyring, and nothing else failed (key-id mismatch, possible key",
		"     rotation). Pin the retired keys as well and re-run; if no rotation is",
		"     known to have happened, treat it as a possible forgery. Any other",
		"     failure, including a forged signature under a pinned key, is exit 1",
		"  3  bundle parse error, key load error, invalid flag value (including an\n     unrecognized flag), an internal error, or the report could not be written\n     to standard output",
	}, "\n")
}

// Execute is the mpe audit bundle verify subcommand's cli.ActionFunc. Unlike other
// mpe subcommands, verify cannot signal its outcome via a returned error: it
// needs exit codes 0, 1, 3 and 4 (see Usage), and a non-nil error from an urfave/cli
// Action always maps to exit 1 in cmd/mpe/main.go. Execute therefore prints
// directly to stdout/stderr and exits the process itself; Run below holds
// the testable logic.
func Execute(_ context.Context, cmd *cli.Command) error {
	code := Run(cmd, os.Stdout, os.Stderr)
	os.Exit(code)
	return nil // unreachable
}

// Run performs the verification and returns the process exit code. It is
// separated from Execute so tests can exercise it without forking a
// subprocess to observe os.Exit. A panic anywhere in it is an internal error:
// it is reported on stderr and mapped to exit 3, never left to Go's own exit
// code 2 for a panic, which is not a verification result.
func Run(cmd *cli.Command, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			mustFprintf(stderr, "Error: internal error (the verifier crashed; this is not a verification result): %s\n", verifyio.Sanitize(fmt.Sprint(r)))
			code = verifyio.ExitUsage
		}
	}()
	return run(cmd, stdout, stderr)
}

func run(cmd *cli.Command, stdout, stderr io.Writer) int {
	bundlePath, ok := bundleArg(cmd, stderr)
	if !ok {
		return 3
	}

	publicKeyPaths := cmd.StringSlice("public-key")
	if len(publicKeyPaths) == 0 {
		mustFprintln(stderr, "Error: --public-key is required")
		mustFprintln(stderr, Usage())
		return 3
	}

	// Standard input cannot be both the keyring and the bundle.
	if bundlePath == "" || bundlePath == "-" {
		for _, p := range publicKeyPaths {
			if p == verifyio.StdinKey {
				mustFprintln(stderr, "Error: --public-key - reads the keyring from standard input, so the bundle must be a file, not standard input")
				return 3
			}
		}
	}

	pinned, err := verifyio.LoadNotaryKeys(publicKeyPaths)
	if err != nil {
		mustFprintf(stderr, "Error: failed to load public key: %v\n", err)
		return 3
	}
	// Always verify through a keyring so every pinned key's id is derived
	// from the key itself and the bundle's key_id acts as a
	// selector: a bundle signed under an unpinned key is not verified (exit 4,
	// or 1 if anything else failed) instead of being silently checked against
	// whatever key was supplied.
	pubKey, err := auditverify.NewKeyring(pinned...)
	if err != nil {
		mustFprintf(stderr, "Error: failed to load public key: %v\n", err)
		return 3
	}

	// Kept as a bare interface{} so "no key given" stays a nil interface, not a
	// typed nil pointer that would read as a key.
	var immudbPubKey interface{}
	if path := cmd.String("immudb-public-key"); path != "" {
		k, err := verifyio.LoadImmudbKey(path)
		if err != nil {
			mustFprintf(stderr, "Error: failed to load immudb public key: %v\n", err)
			return 3
		}
		immudbPubKey = k
	}

	// A gate flag that is given but empty must not silently turn the gate off
	// (a script passing "$ID" with ID unset would otherwise verify any genuine
	// record), so an empty value is a usage error.
	for _, name := range []string{"require-anchor", "expect-record-id", "expect-immudb-database", "expect-s3-bucket"} {
		if cmd.IsSet(name) && strings.TrimSpace(cmd.String(name)) == "" {
			mustFprintf(stderr, "Error: --%s was given an empty value; omit the flag to not apply it\n", name)
			return 3
		}
	}

	var requireAnchor auditverify.RequireAnchor
	if cmd.IsSet("require-anchor") {
		requireAnchor, err = parseRequireAnchor(cmd.String("require-anchor"))
		if err != nil {
			mustFprintf(stderr, "Error: %v\n", err)
			return 3
		}
	}

	// --expect-immudb-database only means something if the immudb anchor is
	// actually checked: with the anchor absent or unkeyed the library skips it
	// (exit 0) and the pin is never compared. Demand the key, and make the
	// anchor mandatory so a stripped anchor cannot bypass the pin.
	if cmd.String("expect-immudb-database") != "" {
		if immudbPubKey == nil {
			mustFprintln(stderr, "Error: --expect-immudb-database requires --immudb-public-key (without it the immudb anchor is not checked and the database pin would never be compared)")
			return 3
		}
		if requireAnchor.S3 {
			mustFprintln(stderr, "Error: --expect-immudb-database implies --require-anchor immudb, which cannot be combined with --require-anchor s3: a root is anchored to exactly one backend")
			return 3
		}
		requireAnchor.Immudb = true
	}

	// --expect-s3-bucket is compared only when the s3 anchor is checked, so it
	// makes that anchor mandatory, as the immudb pin does.
	if cmd.String("expect-s3-bucket") != "" {
		if requireAnchor.Immudb {
			mustFprintln(stderr, "Error: --expect-s3-bucket implies --require-anchor s3, which cannot be combined with --require-anchor immudb or --expect-immudb-database: a root is anchored to exactly one backend")
			return 3
		}
		requireAnchor.S3 = true
	}

	// Check every flag value before reading the bundle: a typo should not be
	// reported only after a long read, or an interactive wait on standard input.
	trustedNowMs := time.Now().UnixMilli()
	if cmd.IsSet("trusted-now") {
		raw := cmd.String("trusted-now")
		trustedNowMs, err = timeparse.Parse("trusted-now", raw, time.Now())
		if err != nil {
			mustFprintf(stderr, "Error: %v\n", err)
			return 3
		}
	}

	maxAnchorDelay, err := verifyio.AnchorDelay(cmd)
	if err != nil {
		mustFprintf(stderr, "Error: %v\n", err)
		return 3
	}

	// Without the immudb key the immudb anchor is not checked, so the delay
	// bound would be accepted and then never applied.
	if cmd.IsSet("max-anchor-delay") && immudbPubKey == nil {
		mustFprintln(stderr, "Error: --max-anchor-delay requires --immudb-public-key (without it the immudb anchor is not checked and the bound would never be applied)")
		return 3
	}

	if bundlePath == "" || bundlePath == "-" {
		stdinNotice(stderr, term.IsTerminal(int(os.Stdin.Fd()))) // #nosec G115 -- a file descriptor fits in int
	}
	bundleBytes, err := loadBundle(bundlePath)
	if err != nil {
		mustFprintf(stderr, "Error: failed to load bundle: %v\n", err)
		return 3
	}
	bundle, err := auditverify.DecodeBundle(bundleBytes)
	if err != nil {
		mustFprintf(stderr, "Error: %v\n", err)
		return 3
	}

	result, err := auditverify.VerifyBundle(bundle, pubKey, trustedNowMs, auditverify.Options{
		MaxAnchorDelay:         maxAnchorDelay,
		ImmudbPublicKey:        immudbPubKey,
		RequireAnchor:          requireAnchor,
		RequireChain:           cmd.Bool("require-chain"),
		ExpectedRecordID:       cmd.String("expect-record-id"),
		ExpectedImmudbDatabase: cmd.String("expect-immudb-database"),
		ExpectedS3Bucket:       cmd.String("expect-s3-bucket"),

		AcceptS3ConsistencyOnly: cmd.Bool("accept-s3-consistency-only"),
	})
	if err != nil {
		mustFprintf(stderr, "Error: %v\n", err)
		return 3
	}

	out := &verifyio.TrackingWriter{W: stdout}
	printResult(out, result)
	return verifyio.CleanOnlyIfDelivered(result.ExitCode, out, stderr)
}

// bundleArg returns the bundle path: the --bundle flag, or the command's single
// positional argument. "" (nothing given) or "-" means standard input. Giving
// the bundle twice, or more than one positional argument, is a usage error (a
// flag value that lost its flag would otherwise be silently taken for, or
// ignored beside, the bundle). A command that does not define --bundle (inspect)
// never sees it set.
func bundleArg(cmd *cli.Command, stderr io.Writer) (string, bool) {
	flagged := cmd.IsSet("bundle")
	switch n := cmd.Args().Len(); {
	case n > 1:
		mustFprintf(stderr, "Error: unexpected argument %q: exactly one bundle file is expected (put all flags before it)\n", cmd.Args().Get(1))
		return "", false
	case n == 1 && flagged:
		mustFprintf(stderr, "Error: unexpected argument %q: give the bundle once, as --bundle or as a single positional argument\n", cmd.Args().First())
		return "", false
	case flagged:
		path := cmd.String("bundle")
		if path == "" {
			mustFprintln(stderr, "Error: --bundle was given an empty value; use - for standard input")
			return "", false
		}
		return path, true
	case n == 1:
		return cmd.Args().First(), true
	default:
		return "", true
	}
}

// maxInputBytes bounds how much this CLI will read from any single
// operator-supplied bundle (file or stdin) -- defense in depth against an
// accidental (or adversarial) multi-gigabyte input exhausting memory. Real
// bundles are, at most, a few MB even for large set bundles; this cap is
// generous relative to that. A var, not a const, so tests can shrink it rather
// than constructing a multi-hundred-MB fixture.
var maxInputBytes int64 = 256 * 1024 * 1024 // 256 MiB

// readCappedFile reads path through a bounded reader so an oversized (or
// unbounded, e.g. a FIFO) file is rejected without first allocating its full
// contents -- os.ReadFile alone would read the whole file into memory
// before any size check could run, defeating maxInputBytes' purpose as a
// memory-exhaustion guard for file inputs the same way it already does for
// stdin (see loadBundle).
func readCappedFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- CLI tool intentionally reads user-provided paths
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only fd; nothing to react to on close failure
	// Read one byte past the cap so an oversized input is detected (rather
	// than silently truncated and handed to the parser as a
	// truncated-but-parseable-looking prefix).
	return io.ReadAll(io.LimitReader(f, maxInputBytes+1))
}

// stdinNotice tells an interactive user that the command is about to read the
// bundle from the terminal, so the wait is not mistaken for a hang. Nothing is
// printed when standard input is a pipe or a file.
func stdinNotice(w io.Writer, interactive bool) {
	if interactive {
		mustFprintln(w, "Reading the bundle from standard input (end with Ctrl-D); pass the bundle file as an argument to read a file.")
	}
}

// loadBundle reads the serialized bundle from path, or from stdin when path is
// empty or "-". Both sources are capped at maxInputBytes.
func loadBundle(path string) ([]byte, error) {
	var data []byte
	var err error
	if path == "" || path == "-" {
		// Read one byte past the cap so an oversized input is detected
		// (rather than silently truncated and handed to the decoder as a
		// truncated-but-parseable-looking prefix).
		data, err = io.ReadAll(io.LimitReader(os.Stdin, maxInputBytes+1))
	} else {
		data, err = readCappedFile(path)
	}
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxInputBytes {
		return nil, fmt.Errorf("bundle exceeds %d byte limit", maxInputBytes)
	}
	return data, nil
}

// parseRequireAnchor parses a comma-separated anchor-type list
// (e.g. "immudb,s3") into an auditverify.RequireAnchor. Requiring both
// types together is rejected outright: a root is anchored to exactly one
// backend (a deployment configures a single anchor backend, never both), so
// requiring both would demand something no genuine bundle can ever satisfy.
func parseRequireAnchor(raw string) (auditverify.RequireAnchor, error) {
	var req auditverify.RequireAnchor
	for _, part := range strings.Split(raw, ",") {
		switch strings.TrimSpace(part) {
		case "":
			continue
		case "immudb":
			req.Immudb = true
		case "s3":
			req.S3 = true
		default:
			return req, fmt.Errorf("invalid --require-anchor type %q (must be immudb or s3)", strings.TrimSpace(part))
		}
	}
	if !req.Immudb && !req.S3 {
		return req, fmt.Errorf("invalid --require-anchor %q: name immudb or s3", raw)
	}
	if req.Immudb && req.S3 {
		return req, fmt.Errorf("invalid --require-anchor %q: a root is anchored to exactly one backend; immudb and s3 cannot both be required", raw)
	}
	return req, nil
}
