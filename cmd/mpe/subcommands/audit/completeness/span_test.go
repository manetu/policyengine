//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"context"
	"testing"
	"time"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/internal/cli/verifyio"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

var fixedNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func windowCmd(t *testing.T, args ...string) *cli.Command {
	t.Helper()
	var captured *cli.Command
	cmd := &cli.Command{
		Name:   "completeness",
		Flags:  freshFlags(),
		Action: func(_ context.Context, c *cli.Command) error { captured = c; return nil },
	}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"completeness"}, args...)))
	return captured
}

func TestResolveWindow(t *testing.T) {
	t.Parallel()
	now := fixedNow.UnixMilli()
	day := (24 * time.Hour).Milliseconds()

	from, to, err := resolveWindow(windowCmd(t, "--last", "7d"), fixedNow)
	require.NoError(t, err)
	require.Equal(t, now-7*day, from)
	require.Equal(t, now, to) // --to-ts defaults to now

	from, to, err = resolveWindow(windowCmd(t, "--from-ts", "2026-12-01", "--to-ts", "2026-12-02"), fixedNow)
	require.NoError(t, err)
	require.Equal(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli(), from)
	require.Equal(t, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC).UnixMilli(), to)

	// --last counts back from an explicit end, not from now.
	end := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC).UnixMilli()
	from, to, err = resolveWindow(windowCmd(t, "--last", "1d", "--to-ts", "2026-11-30"), fixedNow)
	require.NoError(t, err)
	require.Equal(t, end-day, from)
	require.Equal(t, end, to)

	_, _, err = resolveWindow(windowCmd(t, "--from-ts", "2026-12-01", "--last", "1d"), fixedNow)
	require.ErrorContains(t, err, "mutually exclusive")
	_, _, err = resolveWindow(windowCmd(t, "--to-ts", "2026-12-01"), fixedNow)
	require.ErrorContains(t, err, "--from-ts or --last is required")
	_, _, err = resolveWindow(windowCmd(t, "--from-ts", "2026-12-03"), fixedNow)
	require.ErrorContains(t, err, "must be after")

	// A span reaching before 1970 is a typo, not a window.
	_, _, err = resolveWindow(windowCmd(t, "--last", "3000w"), fixedNow)
	require.ErrorContains(t, err, "before 1970")
	require.ErrorContains(t, err, "--last is too large")

	// The same problem reached through --from-ts must blame --from-ts, not --last.
	_, _, err = resolveWindow(windowCmd(t, "--from-ts", "1960-01-01", "--to-ts", "now"), fixedNow)
	require.ErrorContains(t, err, "--from-ts 1960-01-01T00:00:00Z is before 1970")
	require.NotContains(t, err.Error(), "--last")
}

func TestRejectForeignAnchorFlags(t *testing.T) {
	t.Parallel()
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t, "--s3-bucket", "b"), "s3"))
	require.ErrorContains(t, rejectForeignAnchorFlags(windowCmd(t, "--s3-bucket", "b"), "immudb"), "--s3-bucket belongs to the s3 anchor")
	require.ErrorContains(t, rejectForeignAnchorFlags(windowCmd(t, "--immudb-host", "h"), "s3"), "--immudb-host belongs to the immudb anchor")
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t, "--s3-bucket", "b"), ""))
}

// --max-anchor-delay is an immudb anchor setting without the immudb- prefix.
func TestRejectForeignAnchorFlagsMaxAnchorDelay(t *testing.T) {
	t.Parallel()
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t, "--max-anchor-delay", "7d"), "immudb"))
	require.ErrorContains(t, rejectForeignAnchorFlags(windowCmd(t, "--max-anchor-delay", "7d"), "s3"), "--max-anchor-delay belongs to the immudb anchor")
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t), "s3"))
}

func TestAnchorDelayConfig(t *testing.T) {
	t.Parallel()
	d, err := verifyio.AnchorDelay(windowCmd(t))
	require.NoError(t, err)
	require.Zero(t, d, "unset selects the library default")

	d, err = verifyio.AnchorDelay(windowCmd(t, "--max-anchor-delay", "7d"))
	require.NoError(t, err)
	require.Equal(t, 7*24*time.Hour, d)

	d, err = verifyio.AnchorDelay(windowCmd(t, "--max-anchor-delay", "0"))
	require.NoError(t, err)
	require.Less(t, int64(d), int64(0), "0 asks for no limit, which must not read as the zero-value default")

	_, err = verifyio.AnchorDelay(windowCmd(t, "--max-anchor-delay", "forever"))
	require.ErrorContains(t, err, "--max-anchor-delay")
}

func TestHeadAgeConfig(t *testing.T) {
	t.Parallel()
	d, err := headAgeConfig(windowCmd(t))
	require.NoError(t, err)
	require.Zero(t, d, "unset selects the 24h default")

	d, err = headAgeConfig(windowCmd(t, "--max-head-age", "1h"))
	require.NoError(t, err)
	require.Equal(t, time.Hour, d)

	d, err = headAgeConfig(windowCmd(t, "--max-head-age", "0"))
	require.NoError(t, err)
	require.Equal(t, scan.NoHeadAgeLimit, d, "an explicit 0 disables; it must not read as the zero-value default")

	for _, bad := range []string{"forever", "-1h", "366d"} {
		_, err = headAgeConfig(windowCmd(t, "--max-head-age", bad))
		require.ErrorContains(t, err, "--max-head-age", bad)
	}
}

// Unlike --max-anchor-delay, --max-head-age applies to both anchor types.
func TestMaxHeadAgeIsNotAForeignAnchorFlag(t *testing.T) {
	t.Parallel()
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t, "--max-head-age", "1h"), "s3"))
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t, "--max-head-age", "1h"), "immudb"))
}

// An exported secret env var must not count as the other backend's flag being
// passed (not parallel: it sets process environment).
func TestRejectForeignAnchorFlagsIgnoresSecretEnv(t *testing.T) {
	t.Setenv("MPE_S3_SECRET_ACCESS_KEY", "x")
	t.Setenv("MPE_S3_SESSION_TOKEN", "y")
	t.Setenv("MPE_IMMUDB_PASSWORD", "z")
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t), "immudb"))
	require.NoError(t, rejectForeignAnchorFlags(windowCmd(t), "s3"))
	// An explicitly typed non-secret foreign flag is still rejected.
	require.ErrorContains(t, rejectForeignAnchorFlags(windowCmd(t, "--s3-bucket", "b"), "immudb"), "--s3-bucket belongs to the s3 anchor")
}

func TestInsecureAnchorWarnings(t *testing.T) {
	t.Parallel()
	require.Len(t, insecureAnchorWarnings(windowCmd(t, "--immudb-allow-insecure"), "immudb"), 1)
	require.Empty(t, insecureAnchorWarnings(windowCmd(t, "--immudb-allow-insecure", "--immudb-ca-cert", "ca.pem"), "immudb"), "a pinned CA means TLS")
	require.Empty(t, insecureAnchorWarnings(windowCmd(t), "immudb"))
	require.Len(t, insecureAnchorWarnings(windowCmd(t, "--s3-allow-insecure", "--s3-endpoint", "http://minio:9000"), "s3"), 1)
	require.Empty(t, insecureAnchorWarnings(windowCmd(t, "--s3-allow-insecure", "--s3-endpoint", "https://minio:9000"), "s3"))
	require.Empty(t, insecureAnchorWarnings(windowCmd(t, "--s3-allow-insecure"), "s3"), "no endpoint override: AWS over https")
}

func TestParseByteSizeFlag(t *testing.T) {
	t.Parallel()
	const mib = int64(1) << 20
	for raw, want := range map[string]int64{
		"1073741824": 1 << 30,
		"512MiB":     512 * mib,
		"512mib":     512 * mib,
		"512M":       512 * mib,
		"4GiB":       4 << 30,
		"4g":         4 << 30,
		"2 GB":       2 << 30,
		"64KiB":      64 << 10,
		"1TiB":       1 << 40,
		"10B":        10,
	} {
		got, err := parseByteSizeFlag(windowCmd(t, "--max-memory", raw), "max-memory")
		require.NoError(t, err, raw)
		require.Equal(t, want, got, raw)
	}

	got, err := parseByteSizeFlag(windowCmd(t), "max-memory")
	require.NoError(t, err)
	require.Zero(t, got, "unset means the scan's default")

	for _, bad := range []string{"0", "-1GiB", "abc", "GiB", "4XB", "4 Gi Bytes", "99999999999TiB", "1.5GiB"} {
		_, err := parseByteSizeFlag(windowCmd(t, "--max-memory", bad), "max-memory")
		require.Error(t, err, bad)
		require.Contains(t, err.Error(), "--max-memory", bad)
	}
}

func TestHumanAhead(t *testing.T) {
	t.Parallel()
	require.Equal(t, "6m0s", humanAhead(6*time.Minute))
	require.Equal(t, "47h0m0s", humanAhead(47*time.Hour))
	require.Equal(t, "2d", humanAhead(48*time.Hour))
	require.Equal(t, "3652d", humanAhead(3652*24*time.Hour+5*time.Hour))
}

func TestHumanAheadMsDoesNotOverflow(t *testing.T) {
	t.Parallel()
	require.Equal(t, "6m0s", humanAheadMs(6*60*1000))
	require.Equal(t, "2d", humanAheadMs(48*3600*1000))
	require.Equal(t, "4383000d", humanAheadMs(4383000*24*3600*1000)) // ~12000 years
	require.NotContains(t, humanAheadMs(253402300799999), "-")
}

func TestCheckFutureTrustedNowHugeGapIsRefused(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, ms := range []int64{12000000000000, 253402300799999, 9223372036854775807} {
		_, err := checkFutureTrustedNow(ms, now, false)
		require.Error(t, err, ms)
		require.Contains(t, err.Error(), "ahead of this machine's clock")
	}
}
