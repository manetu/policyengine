//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

// This file holds the parsing and validation of individual flag values for
// `audit completeness`.

import (
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/internal/cli/timeparse"
	"github.com/urfave/cli/v3"
)

// maxSecretFileBytes bounds a secret file; real secrets are tiny.
const maxSecretFileBytes = 64 * 1024

// resolveSecret returns the secret for flag name: the flag itself (or its
// MPE_* environment variable, which urfave/cli resolves with flag precedence)
// first, otherwise the contents of --<name>-file with trailing newlines
// trimmed. A missing or unreadable file is a configuration error. The secret
// value is never included in an error message.
func resolveSecret(cmd *cli.Command, name string) (string, error) {
	if v := cmd.String(name); v != "" {
		return v, nil
	}
	path := cmd.String(name + "-file")
	if path == "" {
		return "", nil
	}
	f, err := os.Open(path) // #nosec G304 -- CLI tool intentionally reads user-provided paths
	if err != nil {
		return "", fmt.Errorf("failed to read --%s-file: %w", name, err)
	}
	defer f.Close() //nolint:errcheck // read-only fd
	data, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("failed to read --%s-file: %w", name, err)
	}
	if len(data) > maxSecretFileBytes {
		return "", fmt.Errorf("--%s-file is larger than %d bytes", name, maxSecretFileBytes)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// parsePartitions parses a comma-separated list of partition indices and/or
// inclusive ranges ("M-N") into a sorted, deduplicated slice, e.g.
// "0,2,4-6" -> [0 2 4 5 6].
func parsePartitions(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("--partitions is empty (omit the flag to scan every partition)")
	}
	seen := map[int]bool{}
	var out []int
	add := func(n int) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.Index(part, "-"); idx > 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(part[:idx]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(part[idx+1:]))
			if err1 != nil || err2 != nil || hi < lo || lo < 0 {
				return nil, fmt.Errorf("invalid --partitions range %q", part)
			}
			if hi-lo >= maxPartitionRange {
				return nil, fmt.Errorf("--partitions range %q spans more than %d partitions", part, maxPartitionRange)
			}
			for n := lo; n <= hi; n++ {
				add(n)
			}
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid --partitions value %q: %w", part, err)
		}
		if n < 0 {
			return nil, fmt.Errorf("invalid --partitions value %q: partitions are non-negative", part)
		}
		add(n)
	}
	if len(out) == 0 {
		// Only separators ("," or " , ,") passed the blank check above.
		return nil, fmt.Errorf("--partitions %q names no partitions (give numbers or ranges such as 0,2,4-6, or omit the flag to scan every partition)", raw)
	}
	sort.Ints(out)
	return out, nil
}

// maxPartitionRange caps how many partitions one --partitions range may name,
// so a typo like 0-2000000000 cannot allocate without bound.
const maxPartitionRange = 65536

// nowFunc is the clock; tests replace it for deterministic windows.
var nowFunc = time.Now

// resolveWindow turns --from-ts / --last / --to-ts into the scan's
// [from, to) window in epoch milliseconds. --to-ts defaults to now; the start
// is either --from-ts or, with --last, that span before the end. There is
// deliberately no default start: a silent "last 24h" would let a clean result
// read as covering more than it did.
func resolveWindow(cmd *cli.Command, now time.Time) (fromTS, toTS int64, err error) {
	toTS = now.UnixMilli()
	if cmd.IsSet("to-ts") {
		if toTS, err = timeparse.Parse("to-ts", cmd.String("to-ts"), now); err != nil {
			return 0, 0, err
		}
	}
	switch {
	case cmd.IsSet("from-ts") && cmd.IsSet("last"):
		return 0, 0, fmt.Errorf("--from-ts and --last are mutually exclusive")
	case cmd.IsSet("from-ts"):
		if fromTS, err = timeparse.Parse("from-ts", cmd.String("from-ts"), now); err != nil {
			return 0, 0, err
		}
	case cmd.IsSet("last"):
		span, err := timeparse.ParseLast(cmd.String("last"))
		if err != nil {
			return 0, 0, err
		}
		fromTS = toTS - span.Milliseconds()
	default:
		return 0, 0, fmt.Errorf("--from-ts or --last is required")
	}
	if fromTS < 0 {
		// Name the flag that actually produced the start: blaming --last for a
		// --from-ts typo sends the user to the wrong option.
		if cmd.IsSet("last") {
			return 0, 0, fmt.Errorf("--last is too large: the window would start before 1970 (%s)", formatMillis(fromTS))
		}
		return 0, 0, fmt.Errorf("--from-ts %s is before 1970; the earliest accepted time is 1970-01-01", formatMillis(fromTS))
	}
	if toTS <= fromTS {
		return 0, 0, fmt.Errorf("the window end (%s) must be after its start (%s)", formatMillis(toTS), formatMillis(fromTS))
	}
	return fromTS, toTS, nil
}

// parseIntFlag parses an optional integer flag from its string form so a bad
// value is reported as a configuration error (exit 3) rather than being
// short-circuited by the framework to exit 1. An unset flag yields 0, meaning
// "use the default".
func parseIntFlag(cmd *cli.Command, name string, min, max int) (int, error) {
	if !cmd.IsSet(name) {
		return 0, nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(cmd.String(name)))
	if err != nil {
		return 0, fmt.Errorf("invalid --%s %q: must be an integer", name, cmd.String(name))
	}
	if v < min || v > max {
		return 0, fmt.Errorf("invalid --%s %d: must be between %d and %d", name, v, min, max)
	}
	return v, nil
}

// parseTimeoutFlag parses an optional positive duration flag (e.g. "90s").
// An unset flag yields 0, meaning "use the default".
func parseTimeoutFlag(cmd *cli.Command, name string) (time.Duration, error) {
	if !cmd.IsSet(name) {
		return 0, nil
	}
	raw := strings.TrimSpace(cmd.String(name))
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid --%s %q: must be a duration such as 90s or 10m", name, raw)
	}
	if d <= 0 {
		return 0, fmt.Errorf("invalid --%s %q: must be positive", name, raw)
	}
	return d, nil
}

// parseByteSizeFlag parses an optional size such as "4GiB", "512MiB", "2G" or a
// plain byte count. Units are binary (K, M, G, T and their KiB/MiB/GiB/TiB
// forms are all powers of 1024), case-insensitive; the value must be positive.
// An unset flag is 0, which the scan reads as its default.
func parseByteSizeFlag(cmd *cli.Command, name string) (int64, error) {
	if !cmd.IsSet(name) {
		return 0, nil
	}
	raw := strings.TrimSpace(cmd.String(name))
	bad := fmt.Errorf("invalid --%s %q: must be a positive size such as 4GiB, 512MiB or 1073741824", name, raw)
	digits := strings.TrimRight(raw, "KkMmGgTtIiBb")
	unit := strings.ToUpper(strings.TrimSpace(raw[len(digits):]))
	n, err := strconv.ParseInt(strings.TrimSpace(digits), 10, 64)
	if err != nil || n <= 0 {
		return 0, bad
	}
	var shift uint
	switch strings.TrimSuffix(strings.TrimSuffix(unit, "B"), "I") {
	case "":
		if unit != "" && unit != "B" {
			return 0, bad
		}
	case "K":
		shift = 10
	case "M":
		shift = 20
	case "G":
		shift = 30
	case "T":
		shift = 40
	default:
		return 0, bad
	}
	if n > math.MaxInt64>>shift {
		return 0, fmt.Errorf("invalid --%s %q: too large", name, raw)
	}
	return n << shift, nil
}

// headAgeConfig turns --max-head-age into scan.Config.MaxHeadAge: unset
// selects the 24h default, an explicit 0 disables the check (and the report
// says so). Unlike --max-anchor-delay it applies to both anchor types.
func headAgeConfig(cmd *cli.Command) (time.Duration, error) {
	if !cmd.IsSet("max-head-age") {
		return 0, nil
	}
	d, disabled, err := timeparse.ParseBound("max-head-age", cmd.String("max-head-age"))
	if err != nil {
		return 0, err
	}
	if disabled {
		return scan.NoHeadAgeLimit, nil
	}
	return d, nil
}

// hasEnvSource reports whether f can take its value from an environment
// variable (a string flag with a Sources chain, as the secret flags have).
func hasEnvSource(f cli.Flag) bool {
	sf, ok := f.(*cli.StringFlag)
	return ok && len(sf.Sources.Chain) > 0
}

// rejectForeignAnchorFlags fails when a flag that belongs to the other anchor
// backend is set. Silently ignoring, say, --s3-bucket under --anchor-type
// immudb hides a mixed-up invocation (wrong credentials, or a forgotten
// --anchor-type) that would otherwise scan a different target than intended.
func rejectForeignAnchorFlags(cmd *cli.Command, anchorType string) error {
	foreign := map[string]string{"s3": "immudb-", "immudb": "s3-"}[anchorType]
	if foreign == "" {
		return nil // unknown/missing type is reported by the caller
	}
	// --max-anchor-delay has no backend prefix but is an immudb anchor setting:
	// an S3 root is held under Object Lock instead.
	if anchorType == "s3" && cmd.IsSet("max-anchor-delay") {
		return fmt.Errorf("--max-anchor-delay belongs to the immudb anchor but --anchor-type is s3")
	}
	for _, f := range Flags {
		// A flag that can be fed from an environment variable (the secrets) is
		// "set" by an exported MPE_* variable even when the operator never
		// typed it. Exporting both backends' credentials is legitimate, so
		// such flags are exempt; the unused value is simply ignored.
		if hasEnvSource(f) {
			continue
		}
		for _, name := range f.Names() {
			if strings.HasPrefix(name, foreign) && cmd.IsSet(name) {
				return fmt.Errorf("--%s belongs to the %s anchor but --anchor-type is %s", name, strings.TrimSuffix(foreign, "-"), anchorType)
			}
		}
	}
	return nil
}

// insecureAnchorWarnings names the cleartext transports the anchor flags
// select, mirroring the notary warning: --immudb-allow-insecure sends the
// immudb password in an HTTP request body, and an http:// --s3-endpoint sends
// the S3 request (and its signature) unencrypted.
func insecureAnchorWarnings(cmd *cli.Command, anchorType string) []string {
	var w []string
	switch anchorType {
	case "immudb":
		if cmd.Bool("immudb-allow-insecure") && cmd.String("immudb-ca-cert") == "" {
			w = append(w, "--immudb-allow-insecure with no --immudb-ca-cert selects plain HTTP; the immudb username and password are sent in cleartext")
		}
	case "s3":
		if cmd.Bool("s3-allow-insecure") && strings.HasPrefix(strings.ToLower(cmd.String("s3-endpoint")), "http://") {
			w = append(w, "--s3-endpoint is plain HTTP (--s3-allow-insecure); S3 traffic is sent in cleartext")
		}
	}
	return w
}
