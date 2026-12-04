//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

var durationRe = regexp.MustCompile(
	`^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)

// ParseDuration parses an ISO 8601 duration string (e.g. "P6M", "P1Y30D",
// "PT1H") into milliseconds. Months are approximated as 30.4375 days
// (365.25/12); years as 365 days. Returns an error for an invalid or empty
// string, or for a "T" with no time component after it. The lengths are fixed
// by the specification (spec "Retention") so that every verifier computes the
// same floor.
func ParseDuration(s string) (int64, error) {
	m := durationRe.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("auditcore: invalid ISO 8601 duration: %q", s)
	}
	allEmpty := true
	for _, g := range m[1:] {
		if g != "" {
			allEmpty = false
			break
		}
	}
	if allEmpty {
		return 0, fmt.Errorf("auditcore: invalid or empty ISO 8601 duration: %q", s)
	}
	if strings.Contains(s, "T") && m[5] == "" && m[6] == "" && m[7] == "" {
		return 0, fmt.Errorf("auditcore: ISO 8601 duration has a \"T\" with no time component: %q", s)
	}
	const (
		msS = int64(1000)
		msM = 60 * msS
		msH = 60 * msM
		msD = 24 * msH
		msW = 7 * msD
	)
	msMo := int64(30.4375 * float64(msD))
	msY := int64(365 * msD)
	// toMs converts one component's digit string to milliseconds, checking
	// both the ParseInt and the n*unit multiplication for overflow: a component
	// that fits int64 on its own can still overflow once multiplied by its
	// unit, and an unchecked multiply would wrap silently and understate the
	// duration.
	toMs := func(g string, unit int64) (int64, error) {
		if g == "" {
			return 0, nil
		}
		n, err := strconv.ParseInt(g, 10, 64)
		if err != nil {
			// durationRe only admits digit runs, so this is exclusively a
			// component too large for int64 itself.
			return 0, fmt.Errorf("auditcore: invalid ISO 8601 duration %q: component %q out of range: %w", s, g, err)
		}
		if n != 0 && n > math.MaxInt64/unit {
			return 0, fmt.Errorf("auditcore: invalid ISO 8601 duration %q: component %q overflows int64 milliseconds", s, g)
		}
		return n * unit, nil
	}
	components := []struct {
		g    string
		unit int64
	}{
		{m[1], msY}, {m[2], msMo}, {m[3], msW}, {m[4], msD},
		{m[5], msH}, {m[6], msM}, {m[7], msS},
	}
	var total int64
	for _, c := range components {
		v, err := toMs(c.g, c.unit)
		if err != nil {
			return 0, err
		}
		// Every component is non-negative (durationRe only admits \d+, and
		// every unit constant above is positive), so int64::MAX is the
		// only overflow direction the running sum can hit.
		if total > math.MaxInt64-v {
			return 0, fmt.Errorf("auditcore: invalid ISO 8601 duration %q: total duration overflows int64 milliseconds", s)
		}
		total += v
	}
	return total, nil
}

// authorizedFloor returns the lowest notary_ts_to (epoch-ms) a root may have and
// still be required to hold all its records, under retention policy p at
// trustedNowMs.
//
//   - an absent policy, or RETAIN_ALL: no deletion is authorized; returns 0.
//   - RELATIVE: floor = trustedNowMs - ParseDuration(duration); a root older than
//     the floor may have had its records deleted by the operator's retention
//     policy, so their absence is not tampering. A negative trustedNowMs is
//     rejected.
//
// Any other mode, including an unspecified one that is present, is an error: a
// present but unusable policy is never read as retain-all (spec "Retention").
func authorizedFloor(p *notaryv1.RetentionPolicy, trustedNowMs int64) (int64, error) {
	if p == nil {
		return 0, nil
	}
	switch p.GetMode() {
	case notaryv1.RetentionPolicy_RETAIN_ALL:
		return 0, nil
	case notaryv1.RetentionPolicy_RELATIVE:
		d, err := ParseDuration(p.GetDuration())
		if err != nil {
			return 0, err
		}
		if trustedNowMs < 0 {
			return 0, fmt.Errorf("auditcore: negative trusted clock %d", trustedNowMs)
		}
		// trustedNowMs >= 0 and d >= 0, so the subtraction cannot wrap.
		return trustedNowMs - d, nil
	default:
		return 0, fmt.Errorf("auditcore: unusable retention-policy mode %s", p.GetMode())
	}
}

// RootFloorOK evaluates a signed root's retention policy at trustedNowMs, using
// the root's own notary_ts_to: true when the root must still have all its
// records, false when the floor has passed (absence is expected), nil when the
// root or its policy is unusable (fail closed). An absent policy is retain-all;
// a present one with an unspecified mode is unusable, never a silent retain-all.
func RootFloorOK(root *notaryv1.SignedRoot, trustedNowMs int64) *bool {
	if root.GetNotaryTsTo() <= 0 {
		return nil
	}
	floor, err := authorizedFloor(root.GetRetention(), trustedNowMs)
	if err != nil {
		return nil
	}
	ok := root.GetNotaryTsTo() >= floor
	return &ok
}
