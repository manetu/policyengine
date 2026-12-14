//
//  Copyright © Manetu Inc. All rights reserved.
//

package options

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/pkg/core/accesslog"
	"github.com/manetu/policyengine/pkg/core/backend"
	"github.com/manetu/policyengine/pkg/core/config"
	"github.com/manetu/policyengine/pkg/core/opa"
)

type stubBackendFactory struct{ backend.Factory }

func TestWithAccessLog(t *testing.T) {
	f := accesslog.NewNullFactory()
	var o EngineOptions
	WithAccessLog(f)(&o)
	assert.Same(t, f, o.AccessLogFactory)
}

func TestWithBackend(t *testing.T) {
	config.Init()
	prev := config.VConfig.GetBool(config.MockEnabled)
	t.Cleanup(func() { config.VConfig.Set(config.MockEnabled, prev) })
	f := &stubBackendFactory{}

	config.VConfig.Set(config.MockEnabled, false)
	var o EngineOptions
	WithBackend(f)(&o)
	assert.Same(t, f, o.BackendFactory)

	// In mock mode the supplied factory is ignored.
	config.VConfig.Set(config.MockEnabled, true)
	var m EngineOptions
	WithBackend(f)(&m)
	assert.Nil(t, m.BackendFactory)
}

func TestWithCompilerOptions(t *testing.T) {
	var o EngineOptions
	WithCompilerOptions(opa.WithDefaultTracing(true), opa.WithDefaultTracing(false))(&o)
	require.Len(t, o.CompilerOptions, 2)

	WithCompilerOptions()(&o)
	assert.Empty(t, o.CompilerOptions)
}

func TestSetProbeMode(t *testing.T) {
	var a AuthzOptions
	SetProbeMode(true)(&a)
	assert.True(t, a.Probe)
	SetProbeMode(false)(&a)
	assert.False(t, a.Probe)
}
