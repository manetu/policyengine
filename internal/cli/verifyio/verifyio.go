//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package verifyio holds the terminal-output and usage-error helpers shared
// by the mpe audit subcommands.
package verifyio

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/urfave/cli/v3"

	"github.com/manetu/policyengine/internal/cli/timeparse"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
)

// ExitUsage is the exit code for a configuration or usage error, distinct
// from 1 (tampering / failed check) so scripts can tell them apart.
const ExitUsage = 3

// Exit is the process exit function; tests may replace it.
var Exit = os.Exit

// Sanitize replaces control and non-printable runes with a visible \xNN (or
// \uNNNN) escape, so an operator can see something was neutralized, in an
// untrusted string (bundle field, or a value fetched live from the notary
// proxy or an anchor backend) before it reaches the terminal. Without it a
// crafted value carrying ANSI/terminal escape sequences could rewrite or
// hide prior output on an operator's screen. Invalid UTF-8 decodes to the
// harmless replacement rune rather than being dropped.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

// EscapeJSONUnprintable rewrites every non-printable rune in already-encoded JSON
// as a \uXXXX escape, so untrusted content in a report cannot drive a terminal
// or reorder what the reader sees. encoding/json leaves DEL, the C1 controls,
// and format characters such as bidi overrides raw. Outside a string the only
// non-printable character JSON text here contains is the indentation newline,
// so every other one sits inside a string, where the escape is valid.
func EscapeJSONUnprintable(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || unicode.IsPrint(r):
			b.WriteRune(r)
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "\\u%04x\\u%04x", hi, lo)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

// ShellQuote makes s safe to print inside a command line meant to be pasted
// into a POSIX shell: it neutralizes control characters (see Sanitize) and wraps
// the result in single quotes.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(Sanitize(s), "'", `'\''`) + "'"
}

// OnUsageError is a cli.OnUsageErrorFunc for the verify commands: it prints
// the error once and exits ExitUsage (3) instead of letting the framework
// return it to main, which would exit 1 -- the code reserved for tampering.
func OnUsageError(_ context.Context, _ *cli.Command, err error, _ bool) error {
	fmt.Fprintf(os.Stderr, "Error: %s\n", Sanitize(err.Error()))
	Exit(ExitUsage)
	return err
}

// TrackingWriter remembers the first error from the wrapped writer, so a
// command that prints through the swallow-errors helpers can still tell
// afterwards that its report never reached the reader.
type TrackingWriter struct {
	W   io.Writer
	err error
}

// Write implements io.Writer.
func (t *TrackingWriter) Write(p []byte) (int, error) {
	n, err := t.W.Write(p)
	if err != nil && t.err == nil {
		t.err = err
	}
	return n, err
}

// Err is the first write error, or nil.
func (t *TrackingWriter) Err() error { return t.err }

// CleanOnlyIfDelivered returns exitCode, except that a clean exit (0) becomes
// ExitUsage when the report could not be written to stdout (for example a full
// disk): an empty or truncated report must never be paired with "verified".
// Non-zero codes are kept, since they already signal a problem.
func CleanOnlyIfDelivered(exitCode int, out *TrackingWriter, stderr io.Writer) int {
	if exitCode == 0 && out.Err() != nil {
		_, _ = fmt.Fprintf(stderr, "Error: the report could not be written to standard output (%v); not reporting success\n", out.Err())
		return ExitUsage
	}
	return exitCode
}

// AnchorDelay reads --max-anchor-delay for the verifier's anchor-delay bound:
// unset selects the library default (0), and 0 on the command line disables the
// check (auditverify.NoAnchorDelayLimit). Shared by every subcommand that takes
// the flag.
func AnchorDelay(cmd *cli.Command) (time.Duration, error) {
	if !cmd.IsSet("max-anchor-delay") {
		return 0, nil
	}
	d, disabled, err := timeparse.ParseBound("max-anchor-delay", cmd.String("max-anchor-delay"))
	if err != nil {
		return 0, err
	}
	if disabled {
		return auditverify.NoAnchorDelayLimit, nil
	}
	return d, nil
}
