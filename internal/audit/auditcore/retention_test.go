//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func TestParseDuration(t *testing.T) {
	t.Parallel()

	const day = int64(24 * 60 * 60 * 1000)
	cases := []struct {
		in   string
		want int64
	}{
		{"P6M", int64(6 * 30.4375 * float64(day))},
		{"P1Y", 365 * day},
		{"PT1H", 60 * 60 * 1000},
		{"P1Y30D", 365*day + 30*day},
		{"P1W", 7 * day},
	}
	for _, c := range cases {
		got, err := ParseDuration(c.in)
		require.NoError(t, err, c.in)
		assert.Equal(t, c.want, got, c.in)
	}
}

func TestParseDurationRejectsInvalidOrEmpty(t *testing.T) {
	t.Parallel()

	for _, in := range []string{"", "garbage", "6M", "P", "PT", "P1DT"} {
		_, err := ParseDuration(in)
		assert.Errorf(t, err, "expected error for %q", in)
	}
}

// TestParseDurationRejectsOverflowingComponent guards against a component
// too large for int64 (e.g. a corrupted or adversarial retention.P)
// being silently treated as 0 -- which would understate the parsed duration
// and could let an authorized-absent check pass when it should fail closed.
func TestParseDurationRejectsOverflowingComponent(t *testing.T) {
	t.Parallel()

	_, err := ParseDuration("P99999999999999999999Y")
	assert.Error(t, err)
}

// TestParseDurationRejectsOverflowingProduct is a regression test:
// a component that fits int64 on its own (unlike the digit-run-too-long
// case above) can still overflow once multiplied by its unit -- must be
// surfaced as an error, not silently wrapped to a garbage value.
func TestParseDurationRejectsOverflowingProduct(t *testing.T) {
	t.Parallel()

	// 9999999999 fits int64 comfortably, but 9999999999 * msY (365 days in
	// ms) overflows int64.
	_, err := ParseDuration("P9999999999Y")
	assert.Error(t, err)
}

// TestParseDurationRejectsOverflowingSum is a regression test for the related
// summation half: the Y and H components each convert to milliseconds
// individually without overflowing (~4.73e18 and ~4.70e18 respectively,
// both under math.MaxInt64 ~9.223e18), but their sum (~9.43e18) does.
func TestParseDurationRejectsOverflowingSum(t *testing.T) {
	t.Parallel()

	_, err := ParseDuration("P150000000YT1306000000000H")
	assert.Error(t, err)
}

func TestAuthorizedFloor(t *testing.T) {
	t.Parallel()

	now := int64(1_700_000_000_000)
	relative := func(p string) *notaryv1.RetentionPolicy {
		return &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RELATIVE, Duration: p}
	}

	floor, err := authorizedFloor(&notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RETAIN_ALL}, now)
	require.NoError(t, err)
	assert.Equal(t, int64(0), floor)

	floor, err = authorizedFloor(nil, now)
	require.NoError(t, err)
	assert.Equal(t, int64(0), floor, "a wholly absent policy is retain-all")

	floor, err = authorizedFloor(relative("P6M"), now)
	require.NoError(t, err)
	d, _ := ParseDuration("P6M")
	assert.Equal(t, now-d, floor)

	// A present policy with no usable mode errors; only an ABSENT one defaults.
	_, err = authorizedFloor(&notaryv1.RetentionPolicy{}, now)
	assert.Error(t, err)

	_, err = authorizedFloor(relative("P1D"), -1)
	require.Error(t, err)
	_, err = authorizedFloor(relative("P1D"), math.MinInt64)
	require.Error(t, err)
}

func TestRootFloorOK(t *testing.T) {
	const now = int64(1_800_000_000_000)
	year := int64(365 * 24 * 3600 * 1000)
	relative := func(p string) *notaryv1.RetentionPolicy {
		return &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RELATIVE, Duration: p}
	}
	root := func(ts int64, rp *notaryv1.RetentionPolicy) *notaryv1.SignedRoot {
		return &notaryv1.SignedRoot{NotaryTsTo: ts, Retention: rp}
	}

	// an absent policy is retain-all: the record must be present
	require.NotNil(t, RootFloorOK(root(now-10*year, nil), now))
	assert.True(t, *RootFloorOK(root(now-10*year, nil), now))
	retainAll := &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RETAIN_ALL}
	assert.True(t, *RootFloorOK(root(now-10*year, retainAll), now))

	// relative: past the floor means absence is authorized, inside it does not
	assert.False(t, *RootFloorOK(root(now-2*year, relative("P1Y")), now))
	assert.True(t, *RootFloorOK(root(now-1000, relative("P1Y")), now))

	// unusable input fails closed
	assert.Nil(t, RootFloorOK(root(0, nil), now), "a non-positive notary_ts_to")
	assert.Nil(t, RootFloorOK(root(-5, retainAll), now))
	assert.Nil(t, RootFloorOK(root(now, &notaryv1.RetentionPolicy{}), now), "an unspecified mode is not retain-all")
	assert.Nil(t, RootFloorOK(root(now, relative("soon")), now), "an unparsable duration")
}
