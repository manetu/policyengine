//
//  Copyright © Manetu Inc. All rights reserved.
//

package core

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/pkg/core/options"
	events "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/events/v1"
)

type recordingStream struct {
	sent []*events.AccessRecord
	err  error
}

func (s *recordingStream) Send(r *events.AccessRecord) error {
	s.sent = append(s.sent, r)
	return s.err
}

func (s *recordingStream) Close() {}

func TestSetOverrideReason(t *testing.T) {
	pe := &PolicyEngine{}

	t.Run("not phase1 clears override", func(t *testing.T) {
		rec := &events.AccessRecord{SystemOverride: true}
		assert.Equal(t, "", pe.setOverrideReason(rec, auditNotPhase1))
		assert.False(t, rec.SystemOverride)
		assert.Nil(t, rec.OverrideReason)
	})

	t.Run("known deny reason", func(t *testing.T) {
		rec := &events.AccessRecord{}
		got := pe.setOverrideReason(rec, -int(events.AccessRecord_JWT_REQUIRED))
		assert.Equal(t, "JWT_REQUIRED", got)
		assert.True(t, rec.SystemOverride)
		assert.Equal(t, events.AccessRecord_JWT_REQUIRED, rec.GetDenyReason())
	})

	t.Run("unknown deny reason", func(t *testing.T) {
		rec := &events.AccessRecord{}
		assert.Equal(t, "", pe.setOverrideReason(rec, -9999))
		assert.True(t, rec.SystemOverride)
		assert.Equal(t, events.AccessRecord_NOT_DENIED, rec.GetDenyReason())
	})

	t.Run("known grant reason", func(t *testing.T) {
		rec := &events.AccessRecord{}
		got := pe.setOverrideReason(rec, int(events.AccessRecord_PUBLIC))
		assert.Equal(t, "PUBLIC", got)
		assert.True(t, rec.SystemOverride)
		assert.Equal(t, events.AccessRecord_PUBLIC, rec.GetGrantReason())
	})

	t.Run("unknown grant reason", func(t *testing.T) {
		rec := &events.AccessRecord{}
		assert.Equal(t, "", pe.setOverrideReason(rec, 9999))
		assert.Equal(t, events.AccessRecord_NOT_GRANTED, rec.GetGrantReason())
	})

	t.Run("zero is treated as a grant", func(t *testing.T) {
		rec := &events.AccessRecord{}
		pe.setOverrideReason(rec, 0)
		assert.True(t, rec.SystemOverride)
		assert.Equal(t, events.AccessRecord_NOT_GRANTED, rec.GetGrantReason())
	})
}

func TestAuditDecisionSending(t *testing.T) {
	porc := map[string]interface{}{"operation": "x"}

	cases := []struct {
		name     string
		aos      *options.AuthzOptions
		logonly  bool
		nilAudit bool
		sendErr  error
		wantSent int
	}{
		{name: "sent", aos: &options.AuthzOptions{}, wantSent: 1},
		{name: "probe suppresses", aos: &options.AuthzOptions{Probe: true}, wantSent: 0},
		{name: "logonly suppresses", aos: &options.AuthzOptions{}, logonly: true, wantSent: 0},
		{name: "nil stream", aos: &options.AuthzOptions{}, nilAudit: true, wantSent: 0},
		{name: "send error is swallowed", aos: &options.AuthzOptions{}, sendErr: errors.New("boom"), wantSent: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &recordingStream{err: tc.sendErr}
			pe := &PolicyEngine{}
			if !tc.nilAudit {
				pe.audit = s
			}
			rec := &events.AccessRecord{}
			pe.auditDecision(tc.aos, rec, "res", "reason", porc, tc.logonly, auditNotPhase1)
			require.Len(t, s.sent, tc.wantSent)
			if tc.wantSent == 1 {
				assert.Same(t, rec, s.sent[0])
			}
		})
	}

	t.Run("phase1 override is recorded", func(t *testing.T) {
		s := &recordingStream{}
		pe := &PolicyEngine{audit: s}
		rec := &events.AccessRecord{}
		pe.auditDecision(&options.AuthzOptions{}, rec, "res", "reason", porc, false, int(events.AccessRecord_VISITOR))
		assert.True(t, rec.SystemOverride)
		assert.Equal(t, events.AccessRecord_VISITOR, rec.GetGrantReason())
		assert.Len(t, s.sent, 1)
	})
}

func TestAccessors(t *testing.T) {
	assert.False(t, (&PolicyEngine{}).IsAllBundles())
	assert.True(t, (&PolicyEngine{includeAllBundles: true}).IsAllBundles())
	assert.Nil(t, (&PolicyEngine{}).GetBackend())
}
