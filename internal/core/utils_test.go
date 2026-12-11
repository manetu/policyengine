//
//  Copyright © Manetu Inc. All rights reserved.
//

package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/pkg/core/model"
	events "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/events/v1"
	notary "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func TestBuildBundleReferenceRecordsFingerprintAlgorithm(t *testing.T) {
	fp := make([]byte, 32)
	br := buildBundleReference(nil, &model.Policy{Mrn: "mrn:iam:policy:p", Fingerprint: fp},
		events.AccessRecord_BundleReference_SYSTEM, "op", events.AccessRecord_GRANT, 0)
	require.Len(t, br.Policies, 1)
	assert.Equal(t, fp, br.Policies[0].Fingerprint)
	assert.Equal(t, notary.HashAlgorithm_SHA_256, br.Policies[0].FingerprintAlg)

	// a value that is not a SHA-256 digest is not labeled as one
	br = buildBundleReference(nil, &model.Policy{Mrn: "mrn:iam:policy:p", Fingerprint: []byte{1, 2, 3}},
		events.AccessRecord_BundleReference_SYSTEM, "op", events.AccessRecord_GRANT, 0)
	assert.Equal(t, notary.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, br.Policies[0].FingerprintAlg)

	// no policy, no fingerprint: the algorithm is left unspecified rather than claimed
	br = buildBundleReference(nil, nil, events.AccessRecord_BundleReference_SYSTEM, "op", events.AccessRecord_DENY, 0)
	assert.Equal(t, notary.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, br.Policies[0].FingerprintAlg)
}

func TestToStringSlice(t *testing.T) {
	tests := []struct {
		name     string
		input    any
		expected []string
	}{
		{
			name:     "nil input returns empty slice",
			input:    nil,
			expected: []string{},
		},
		{
			name:     "[]any with strings extracts correctly",
			input:    []any{"a", "b", "c"},
			expected: []string{"a", "b", "c"},
		},
		{
			name:     "[]any with mixed types skips non-strings",
			input:    []any{"a", 123, "b", true, "c"},
			expected: []string{"a", "b", "c"},
		},
		{
			name:     "[]any empty returns empty slice",
			input:    []any{},
			expected: []string{},
		},
		{
			name:     "[]string returns as-is",
			input:    []string{"x", "y", "z"},
			expected: []string{"x", "y", "z"},
		},
		{
			name:     "[]string empty returns empty slice",
			input:    []string{},
			expected: []string{},
		},
		{
			name:     "unsupported type (int) returns empty slice",
			input:    42,
			expected: []string{},
		},
		{
			name:     "unsupported type (string) returns empty slice",
			input:    "not a slice",
			expected: []string{},
		},
		{
			name:     "unsupported type (map) returns empty slice",
			input:    map[string]string{"key": "value"},
			expected: []string{},
		},
		{
			name:     "[]any with only non-strings returns empty slice",
			input:    []any{1, 2, 3},
			expected: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := toStringSlice(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}
