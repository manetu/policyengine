//
//  Copyright © Manetu Inc. All rights reserved.
//

package verifyio

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"

	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
)

func TestShellQuote(t *testing.T) {
	assert.Equal(t, "'plain'", ShellQuote("plain"))
	assert.Equal(t, `'it'\''s'`, ShellQuote("it's"))
	assert.Equal(t, `'a\x1b[31mb'`, ShellQuote("a\x1b[31mb"))
}

func runAnchorDelay(t *testing.T, args ...string) (time.Duration, error) {
	t.Helper()
	var d time.Duration
	var derr error
	cmd := &cli.Command{
		Name:  "x",
		Flags: []cli.Flag{&cli.StringFlag{Name: "max-anchor-delay"}},
		Action: func(_ context.Context, c *cli.Command) error {
			d, derr = AnchorDelay(c)
			return nil
		},
	}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"x"}, args...)))
	return d, derr
}

func TestAnchorDelay(t *testing.T) {
	d, err := runAnchorDelay(t)
	require.NoError(t, err)
	assert.Equal(t, time.Duration(0), d)

	d, err = runAnchorDelay(t, "--max-anchor-delay", "0")
	require.NoError(t, err)
	assert.Equal(t, auditverify.NoAnchorDelayLimit, d)

	d, err = runAnchorDelay(t, "--max-anchor-delay", "90m")
	require.NoError(t, err)
	assert.Equal(t, 90*time.Minute, d)

	_, err = runAnchorDelay(t, "--max-anchor-delay", "bogus")
	assert.Error(t, err)
}
