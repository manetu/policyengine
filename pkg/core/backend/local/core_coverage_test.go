//
//  Copyright © Manetu Inc. All rights reserved.
//

package local

import (
	"context"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/pkg/common"
	"github.com/manetu/policyengine/pkg/core/opa"
	"github.com/manetu/policyengine/pkg/policydomain"
	"github.com/manetu/policyengine/pkg/policydomain/registry"
	events "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/events/v1"
)

const regoOK = "package authz\ndefault allow = false\n"

// uncompiledBackend builds a backend over hand-built domain models whose
// policies and mappers are NOT compiled, so Ast is nil.
func uncompiledBackend(t *testing.T, models ...*policydomain.IntermediateModel) *Backend {
	t.Helper()
	reg, _, err := registry.NewRegistryPermissiveFromModels(models)
	require.NoError(t, err)
	return newTestBackend(opa.NewCompiler(), reg)
}

func uncompiledModel(name string) *policydomain.IntermediateModel {
	pol := "mrn:iam:policy:p"
	return &policydomain.IntermediateModel{
		Name: name,
		Policies: map[string]policydomain.Policy{
			pol: {IDSpec: policydomain.IDSpec{ID: pol}, Rego: regoOK},
		},
		Roles: map[string]policydomain.PolicyReference{
			"mrn:iam:role:r": {IDSpec: policydomain.IDSpec{ID: "mrn:iam:role:r"}, Policy: pol},
			"mrn:iam:role:missing": {
				IDSpec: policydomain.IDSpec{ID: "mrn:iam:role:missing"},
				Policy: "mrn:iam:policy:nope",
			},
		},
		Operations: []policydomain.Operation{{
			IDSpec:    policydomain.IDSpec{ID: "mrn:op:bad-ref"},
			Selectors: []*regexp.Regexp{regexp.MustCompile(`^bad:.*$`)},
			Policy:    "mrn:iam:policy:nope",
		}},
	}
}

func TestPolicyRefExportErrors(t *testing.T) {
	be := uncompiledBackend(t, uncompiledModel("d"))

	// Policy exists but was never compiled.
	_, perr := be.GetRole(context.Background(), "mrn:iam:role:r")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_UNKNOWN_ERROR, perr.ReasonCode)
	assert.Contains(t, perr.Error(), "no compiled AST")

	// Role references a policy that does not exist.
	_, perr = be.GetRole(context.Background(), "mrn:iam:role:missing")
	require.NotNil(t, perr)
	assert.Contains(t, perr.Error(), "policy not found")

	_, perr = be.getPolicy("mrn:iam:policy:p")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_COMPILATION_ERROR, perr.ReasonCode)
}

func TestGetOperationUnresolvablePolicy(t *testing.T) {
	be := uncompiledBackend(t, uncompiledModel("d"))

	_, perr := be.GetOperation(context.Background(), "bad:x")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_UNKNOWN_ERROR, perr.ReasonCode)

	_, perr = be.GetOperation(context.Background(), "nothing:matches")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_NOTFOUND_ERROR, perr.ReasonCode)
}

func TestExportMapperWithoutAst(t *testing.T) {
	m := uncompiledModel("d")
	m.Mappers = []policydomain.Mapper{{IDSpec: policydomain.IDSpec{ID: "mrn:mapper:m"}, Rego: regoOK}}
	be := uncompiledBackend(t, m)

	_, perr := be.GetMapper(context.Background(), "d")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_COMPILATION_ERROR, perr.ReasonCode)

	_, perr = be.GetMapper(context.Background(), "")
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_COMPILATION_ERROR, perr.ReasonCode)
}

func TestGetMapperMultipleInDomainAndAcrossDomains(t *testing.T) {
	mk := func(name string, n int) *policydomain.IntermediateModel {
		m := &policydomain.IntermediateModel{Name: name}
		for i := 0; i < n; i++ {
			m.Mappers = append(m.Mappers, policydomain.Mapper{IDSpec: policydomain.IDSpec{ID: "mrn:mapper:" + name}})
		}
		return m
	}
	be := uncompiledBackend(t, mk("a", 2), mk("b", 1))
	_, perr := be.GetMapper(context.Background(), "a")
	require.NotNil(t, perr)
	assert.Contains(t, perr.Error(), "multiple mappers")

	_, perr = be.GetMapper(context.Background(), "")
	require.NotNil(t, perr)
	assert.Contains(t, perr.Error(), "multiple mappers")
}

func TestNewBackendAndContext(t *testing.T) {
	f := createTempFileFromTestData(t, "consolidated.yml")
	reg, err := registry.NewRegistry([]string{f})
	require.NoError(t, err)

	svc, err := NewFactory(reg).NewBackend(opa.NewCompiler())
	require.NoError(t, err)
	require.NotNil(t, svc)

	ctxMap, perr := svc.GetContext(context.Background(), []string{"a"})
	assert.Nil(t, perr)
	assert.Empty(t, ctxMap)

	_, perr = svc.GetMapper(context.Background(), "")
	assert.Nil(t, perr)
}

func TestNewBackendCompileFailure(t *testing.T) {
	m := uncompiledModel("d")
	m.Policies["mrn:iam:policy:p"] = policydomain.Policy{
		IDSpec: policydomain.IDSpec{ID: "mrn:iam:policy:p"}, Rego: "this is not rego {{{",
	}
	reg, _, err := registry.NewRegistryPermissiveFromModels([]*policydomain.IntermediateModel{m})
	require.NoError(t, err)

	svc, err := NewFactory(reg).NewBackend(opa.NewCompiler())
	assert.Error(t, err)
	assert.Nil(t, svc)
}

// An operation whose policy resolves but has no compiled AST must surface the
// getPolicy error rather than dereference the (nil) resolver error.
func TestGetOperationUncompiledPolicyDoesNotPanic(t *testing.T) {
	m := uncompiledModel("d")
	m.Operations = []policydomain.Operation{{
		IDSpec:    policydomain.IDSpec{ID: "mrn:op:uncompiled"},
		Selectors: []*regexp.Regexp{regexp.MustCompile(`^uncompiled:.*$`)},
		Policy:    "mrn:iam:policy:p",
	}}
	be := uncompiledBackend(t, m)

	var perr *common.PolicyError
	require.NotPanics(t, func() {
		_, perr = be.GetOperation(context.Background(), "uncompiled:x")
	})
	require.NotNil(t, perr)
	assert.Equal(t, events.AccessRecord_BundleReference_UNKNOWN_ERROR, perr.ReasonCode)
	assert.Contains(t, perr.Error(), "no compiled AST")
}
