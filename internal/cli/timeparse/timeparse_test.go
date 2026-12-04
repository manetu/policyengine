//
//  Copyright © Manetu Inc. All rights reserved.
//

package timeparse

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var fixedNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func TestParse(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw     string
		want    int64
		wantErr string
	}{
		{raw: "1796100000000", want: 1796100000000},
		{raw: "0", want: 0},
		{raw: "now", want: fixedNow.UnixMilli()},
		{raw: "NOW", want: fixedNow.UnixMilli()},
		{raw: "2026-12-01", want: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli()},
		{raw: "2026-12-01T09:00:00Z", want: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC).UnixMilli()},
		{raw: "2026-12-01T09:00:00-05:00", want: time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC).UnixMilli()},
		{raw: "2026-12-01T09:00:00.250Z", want: time.Date(2026, 12, 1, 9, 0, 0, 250_000_000, time.UTC).UnixMilli()},
		{raw: "  2026-12-01  ", want: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli()},
		{raw: "253402300799999", want: 253402300799999},
		{raw: "253402300800000", wantErr: "microseconds or nanoseconds"},
		{raw: "1796100000000000", wantErr: "microseconds or nanoseconds"},
		{raw: "1796100000000000000", wantErr: "microseconds or nanoseconds"},
		{raw: "1796100000", wantErr: "epoch SECONDS"},
		{raw: "2026-12-01T09:00:00", wantErr: "needs a zone"},
		{raw: "2026-12-01 09:00", wantErr: "needs a zone"},
		{raw: "2026-13-45", wantErr: "invalid --x date"},
		{raw: "yesterday", wantErr: "use RFC 3339"},
		{raw: "", wantErr: "needs a value"},
		{raw: "-5", wantErr: "use RFC 3339"},
	}
	for _, c := range cases {
		got, err := Parse("x", c.raw, fixedNow)
		if c.wantErr != "" {
			require.Error(t, err, "input %q", c.raw)
			require.Contains(t, err.Error(), c.wantErr, "input %q", c.raw)
			continue
		}
		require.NoError(t, err, "input %q", c.raw)
		require.Equal(t, c.want, got, "input %q", c.raw)
	}
}

func TestParseBound(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw      string
		want     time.Duration
		disabled bool
		wantErr  bool
	}{
		{raw: "24h", want: 24 * time.Hour},
		{raw: "7d", want: 7 * 24 * time.Hour},
		{raw: "2w", want: 14 * 24 * time.Hour},
		{raw: "90m", want: 90 * time.Minute},
		{raw: "1h30m", want: 90 * time.Minute},
		{raw: " 30s ", want: 30 * time.Second},
		{raw: "365d", want: 365 * 24 * time.Hour},
		{raw: "0", disabled: true},
		{raw: "366d", wantErr: true},
		{raw: "9999999999999d", wantErr: true}, // would overflow time.Duration
		{raw: "0d", wantErr: true},
		{raw: "0s", wantErr: true}, // only a bare 0 means "no limit"
		{raw: "-1h", wantErr: true},
		{raw: "", wantErr: true},
		{raw: "soon", wantErr: true},
		{raw: "1.5", wantErr: true},
	}
	for _, tc := range cases {
		d, disabled, err := ParseBound("max-anchor-delay", tc.raw)
		if tc.wantErr {
			require.Error(t, err, tc.raw)
			require.Contains(t, err.Error(), "--max-anchor-delay")
			continue
		}
		require.NoError(t, err, tc.raw)
		require.Equal(t, tc.disabled, disabled, tc.raw)
		require.Equal(t, tc.want, d, tc.raw)
	}
}

func TestParseLast(t *testing.T) {
	t.Parallel()
	cases := map[string]time.Duration{
		"90m": 90 * time.Minute, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
		"2w": 14 * 24 * time.Hour, "30s": 30 * time.Second, "1h30m": 90 * time.Minute,
	}
	for raw, want := range cases {
		got, err := ParseLast(raw)
		require.NoError(t, err, raw)
		require.Equal(t, want, got, raw)
	}
	for _, bad := range []string{"", "0d", "-1h", "abc", "7", "1y"} {
		_, err := ParseLast(bad)
		require.Error(t, err, bad)
	}
}

func TestParseLastRejectsOverflow(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"200000w", "9223372036854775807s", "999999999999d"} {
		_, err := ParseLast(bad)
		require.Error(t, err, bad)
	}
}
