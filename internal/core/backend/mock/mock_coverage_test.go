//
//  Copyright © Manetu Inc. All rights reserved.
//

package mock

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/pkg/core/config"
	"github.com/manetu/policyengine/pkg/core/opa"
	events "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/events/v1"
)

const (
	policyRego = "package authz\ndefault allow = false\n"
	mapperRego = "package mapper\nporc := input\n"
)

// setMock installs mock.domain.<key> values for the test and removes them on cleanup.
func setMock(t *testing.T, kv map[string]interface{}) {
	t.Helper()
	config.Init()
	for k, v := range kv {
		config.VConfig.Set(mockDomainCfg+"."+k, v)
	}
	t.Cleanup(func() {
		for k := range kv {
			config.VConfig.Set(mockDomainCfg+"."+k, nil)
		}
	})
}

func newBackend(t *testing.T) *Backend {
	t.Helper()
	config.Init()
	svc, err := NewFactory().NewBackend(opa.NewCompiler())
	require.NoError(t, err)
	return svc.(*Backend)
}

func policyEntry(mrn string, extra map[string]interface{}) map[string]interface{} {
	m := map[string]interface{}{cfgMrn: mrn}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func TestGetPolicy(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)

	// network error sentinel
	_, perr := b.getPolicy(ctx, "mrn:iam:policy:networkerror")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_NETWORK_ERROR, perr.ReasonCode)

	// no policies configured
	_, perr = b.getPolicy(ctx, "mrn:iam:policy:p")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_NOTFOUND_ERROR, perr.ReasonCode)

	setMock(t, map[string]interface{}{
		"policies": []interface{}{
			map[string]interface{}{"name": "no-mrn"}, // skipped: no mrn
			policyEntry("mrn:iam:policy:noname", map[string]interface{}{cfgPolicyFilename: "a.rego"}),
			policyEntry("mrn:iam:policy:nofile", map[string]interface{}{cfgPolicyName: "main"}),
			policyEntry("mrn:iam:policy:nodata", map[string]interface{}{cfgPolicyName: "main", cfgPolicyFilename: "does-not-exist.rego"}),
			policyEntry("mrn:iam:policy:bad", map[string]interface{}{cfgPolicyName: "main", cfgPolicyFilename: "bad.rego"}),
			policyEntry("mrn:iam:policy:ok", map[string]interface{}{cfgPolicyName: "main", cfgPolicyFilename: "ok.rego"}),
		},
		"filedata": map[string]interface{}{
			"bad": map[string]interface{}{"rego": "not rego {{{"},
			"ok":  map[string]interface{}{"rego": policyRego},
		},
	})

	for _, mrn := range []string{"mrn:iam:policy:noname", "mrn:iam:policy:nofile", "mrn:iam:policy:nodata", "mrn:iam:policy:unknown"} {
		_, perr = b.getPolicy(ctx, mrn)
		require.NotNil(t, perr, mrn)
		assert.Equal(t, events.AccessRecord_BundleReference_NOTFOUND_ERROR, perr.ReasonCode, mrn)
	}

	_, perr = b.getPolicy(ctx, "mrn:iam:policy:bad")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_COMPILATION_ERROR, perr.ReasonCode)

	p, perr := b.getPolicy(ctx, "mrn:iam:policy:ok")
	require.Nil(t, perr)
	assert.Equal(t, "mrn:iam:policy:ok", p.Mrn)
	assert.Len(t, p.Fingerprint, 32)
	assert.NotNil(t, p.Ast)
}

func TestGetOperation(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)

	// not configured
	_, perr := b.GetOperation(ctx, "op:x")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_NOTFOUND_ERROR, perr.ReasonCode)

	setMock(t, map[string]interface{}{
		"operations": []interface{}{
			map[string]interface{}{"no": "selector"},
			map[string]interface{}{cfgSelector: []interface{}{"^nopolicy:.*"}},
			map[string]interface{}{cfgSelector: []interface{}{"^badpolicy:.*"}, cfgPolicy: []interface{}{"mrn:iam:policy:absent"}},
			map[string]interface{}{cfgSelector: []interface{}{"[invalid", "^good:.*"}, cfgPolicy: []interface{}{"mrn:iam:policy:ok"}},
		},
		"policies": []interface{}{
			policyEntry("mrn:iam:policy:ok", map[string]interface{}{cfgPolicyName: "main", cfgPolicyFilename: "ok.rego"}),
		},
		"filedata": map[string]interface{}{"ok": map[string]interface{}{"rego": policyRego}},
	})

	_, perr = b.GetOperation(ctx, "nopolicy:x")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_NOTFOUND_ERROR, perr.ReasonCode)

	_, perr = b.GetOperation(ctx, "badpolicy:x")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_NOTFOUND_ERROR, perr.ReasonCode)

	_, perr = b.GetOperation(ctx, "unmatched:x")
	require.NotNil(t, perr)
	assert.Contains(t, perr.Reason, "operation not found")

	ref, perr := b.GetOperation(ctx, "good:x")
	require.Nil(t, perr)
	assert.Equal(t, "good:x", ref.Mrn)
	assert.Equal(t, "mrn:iam:policy:ok", ref.Policy.Mrn)
}

func TestGetMapper(t *testing.T) {
	ctx := context.Background()
	b := newBackend(t)

	cases := []struct {
		name    string
		mappers interface{}
		code    events.AccessRecord_BundleReference_ReasonCode
		reason  string
	}{
		{"empty []interface{}", []interface{}{}, events.AccessRecord_BundleReference_NOTFOUND_ERROR, "no mappers"},
		{"empty typed slice", []map[string]interface{}{}, events.AccessRecord_BundleReference_NOTFOUND_ERROR, "no mappers"},
		{"wrong type", "nope", events.AccessRecord_BundleReference_NOTFOUND_ERROR, "invalid mapper config type"},
		{"no name", []interface{}{map[string]interface{}{"rego": mapperRego}}, events.AccessRecord_BundleReference_NOTFOUND_ERROR, "mapper name not found"},
		{"no rego", []interface{}{map[string]interface{}{"name": "m"}}, events.AccessRecord_BundleReference_NOTFOUND_ERROR, "mapper rego not found"},
		{"missing rego file", []interface{}{map[string]interface{}{"name": "m", "rego_filename": "does-not-exist.rego"}}, events.AccessRecord_BundleReference_NOTFOUND_ERROR, "failed to read mapper file"},
		{"empty rego", []interface{}{map[string]interface{}{"name": "m", "rego": ""}}, events.AccessRecord_BundleReference_NOTFOUND_ERROR, "mapper rego is empty"},
		{"bad rego", []interface{}{map[string]interface{}{"name": "m", "rego": "not rego {{{"}}, events.AccessRecord_BundleReference_COMPILATION_ERROR, "compilation failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setMock(t, map[string]interface{}{"mappers": tc.mappers})
			m, perr := b.GetMapper(ctx, "")
			require.NotNil(t, perr)
			assert.Nil(t, m)
			assert.Equal(t, tc.code, perr.ReasonCode)
			assert.Contains(t, perr.Reason, tc.reason)
		})
	}

	// not configured at all
	_, perr := b.GetMapper(ctx, "")
	require.NotNil(t, perr)
	assert.Contains(t, perr.Reason, "no mappers found")

	for name, mappers := range map[string]interface{}{
		"yaml style":  []interface{}{map[string]interface{}{"name": "m", "rego": mapperRego}},
		"typed style": []map[string]interface{}{{"name": "m", "rego": mapperRego}},
	} {
		t.Run(name, func(t *testing.T) {
			setMock(t, map[string]interface{}{"mappers": mappers})
			m, perr := b.GetMapper(ctx, "ignored")
			require.Nil(t, perr)
			assert.Equal(t, "", m.Domain)
			assert.NotNil(t, m.Ast)
		})
	}
}

func TestSelectorHelpers(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, convertSelectors([]interface{}{"a", "b"}))
	assert.Equal(t, []string{"a"}, toStringArray([]interface{}{"a"}))
	assert.True(t, matchSelectors("foo:bar", []string{"[bad", "^foo:"}))
	assert.False(t, matchSelectors("foo:bar", []string{"^baz"}))
}

func TestToJSONRejectsBadAnnotation(t *testing.T) {
	_, perr := toJSON(map[string]string{"k": "{not json"})
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_INVALPARAM_ERROR, perr.ReasonCode)
	_, perr = toRichAnnotations(map[string]string{"k": "{not json"})
	assert.NotNil(t, perr)
	assert.Panics(t, func() { unsafeToRichAnnotations(map[string]string{"k": "{not json"}) })
}

func TestGetContext(t *testing.T) {
	b := newBackend(t)
	ctx := context.Background()
	got, perr := b.GetContext(ctx, []string{"plain"})
	require.Nil(t, perr)
	assert.Empty(t, got)
	got, perr = b.GetContext(ctx, []string{"withcontext"})
	require.Nil(t, perr)
	assert.Equal(t, true, got["resolved"])
	_, perr = b.GetContext(ctx, []string{"networkerror"})
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_NETWORK_ERROR, perr.ReasonCode)
}
