//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package timeparse parses user-supplied time flags for the mpe CLI.
package timeparse

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// epochSecondsCeiling is the boundary below which an all-digits timestamp is
// refused as a probable epoch-SECONDS value. 1e11 ms is March 1973, so every
// plausible millisecond timestamp is above it while every plausible seconds
// timestamp (1e9..1e10 for decades around now) is below it. A bare 0 is still
// accepted: it is the epoch itself, the natural "from the beginning".
const epochSecondsCeiling int64 = 100_000_000_000

// epochMillisMax is the last millisecond of year 9999 (9999-12-31T23:59:59.999Z).
// A larger all-digits value is not a plausible epoch-millisecond time; it is
// most likely epoch microseconds or nanoseconds.
const epochMillisMax int64 = 253_402_300_799_999

var (
	allDigits    = regexp.MustCompile(`^[0-9]+$`)
	dateOnly     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	zonelessTime = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(:[0-9]{2}(\.[0-9]+)?)?$`)
)

// Parse turns a user-supplied time into epoch milliseconds. It accepts:
//
//	now                         the current time
//	2026-12-01T09:00:00-05:00   RFC 3339, with an explicit zone (Z or +hh:mm)
//	2026-12-01                  a date, meaning 00:00:00 UTC that day
//	1796100000000               epoch milliseconds
//
// A time of day with no zone is refused rather than guessed, and so is a
// non-zero number below 1e11, which is almost certainly epoch seconds.
func Parse(flagName, raw string, now time.Time) (int64, error) {
	s := strings.TrimSpace(raw)
	switch {
	case s == "":
		return 0, fmt.Errorf("--%s needs a value", flagName)
	case strings.EqualFold(s, "now"):
		return now.UnixMilli(), nil
	case allDigits.MatchString(s):
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid --%s value %q: %w", flagName, raw, err)
		}
		if n != 0 && n < epochSecondsCeiling {
			return 0, fmt.Errorf("invalid --%s value %q: that looks like epoch SECONDS; use epoch milliseconds (e.g. %d000) or a date/RFC 3339 time", flagName, raw, n)
		}
		if n > epochMillisMax {
			return 0, fmt.Errorf("invalid --%s value %q: beyond the end of year 9999 as epoch milliseconds; it may be epoch microseconds or nanoseconds. Use epoch milliseconds or a date/RFC 3339 time", flagName, raw)
		}
		return n, nil
	case dateOnly.MatchString(s):
		t, err := time.Parse("2006-01-02", s)
		if err != nil {
			return 0, fmt.Errorf("invalid --%s date %q: %w", flagName, raw, err)
		}
		return t.UnixMilli(), nil
	case zonelessTime.MatchString(s):
		return 0, fmt.Errorf("invalid --%s value %q: a time of day needs a zone, e.g. %sZ or %s-05:00", flagName, raw, strings.Replace(s, " ", "T", 1), strings.Replace(s, " ", "T", 1))
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return 0, fmt.Errorf("invalid --%s value %q: use RFC 3339 (2026-12-01T09:00:00Z), a date (2026-12-01), \"now\", or epoch milliseconds", flagName, raw)
	}
	return t.UnixMilli(), nil
}

// maxBound is the longest value accepted for a time-span bound flag
// (--max-anchor-delay, --max-head-age). A limit beyond a year protects nothing,
// and "no limit" must be asked for with 0.
const maxBound = 365 * 24 * time.Hour

var spanPattern = regexp.MustCompile(`^([0-9]+)([smhdw])$`)

var spanUnits = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}

// Why parseSpan rejected a value, so that each caller can word its own error.
var (
	errSpanSyntax      = errors.New("not a span")
	errSpanNotPositive = errors.New("span is not positive")
	errSpanTooLarge    = errors.New("span is too large")
)

// parseSpan parses a positive span: a count and a unit (s, m, h, d or w, as in
// 90m, 24h, 7d, 2w), or any time.ParseDuration form such as 1h30m. The caller
// has already trimmed s.
func parseSpan(s string) (time.Duration, error) {
	if m := spanPattern.FindStringSubmatch(s); m != nil {
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || n <= 0 {
			return 0, errSpanNotPositive
		}
		unit := spanUnits[m[2]]
		if n > math.MaxInt64/int64(unit) {
			return 0, errSpanTooLarge
		}
		return time.Duration(n) * unit, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, errSpanSyntax
	}
	return d, nil
}

// ParseLast parses a --last look-back span such as 90m, 24h, 7d or 2w (also any
// time.ParseDuration form such as 1h30m).
func ParseLast(raw string) (time.Duration, error) {
	d, err := parseSpan(strings.TrimSpace(raw))
	switch {
	case errors.Is(err, errSpanNotPositive):
		return 0, fmt.Errorf("invalid --last value %q: the span must be positive", raw)
	case errors.Is(err, errSpanTooLarge):
		return 0, fmt.Errorf("invalid --last value %q: the span is too large", raw)
	case err != nil:
		return 0, fmt.Errorf("invalid --last value %q: use a span such as 90m, 24h, 7d or 2w", raw)
	}
	return d, nil
}

// ParseBound parses the value of a flag that bounds a time span (such as
// --max-anchor-delay or --max-head-age): a span such as 90m, 24h, 7d or 2w (any
// time.ParseDuration form also works), at most 365d. The value 0 means "no
// limit" and is reported as disabled=true rather than as a zero duration, so a
// caller can never mistake it for "use the default".
func ParseBound(flagName, raw string) (d time.Duration, disabled bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "0" {
		return 0, true, nil
	}
	bad := func() (time.Duration, bool, error) {
		return 0, false, fmt.Errorf("invalid --%s %q: use a span such as 90m, 24h or 7d (at most 365d), or 0 for no limit", flagName, raw)
	}
	d, perr := parseSpan(s)
	if perr != nil || d > maxBound {
		return bad()
	}
	return d, false, nil
}
