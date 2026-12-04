//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

func parsedCmd(t *testing.T, args ...string) *cli.Command {
	t.Helper()
	var captured *cli.Command
	cmd := &cli.Command{Name: "completeness", Flags: freshFlags(),
		Action: func(_ context.Context, c *cli.Command) error { captured = c; return nil }}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"completeness"}, args...)))
	return captured
}

// Not parallel: t.Setenv.
func TestResolveSecret(t *testing.T) {
	secrets := []struct{ flag, env string }{
		{"immudb-password", "MPE_IMMUDB_PASSWORD"},
		{"s3-secret-access-key", "MPE_S3_SECRET_ACCESS_KEY"},
		{"s3-session-token", "MPE_S3_SESSION_TOKEN"},
		{"notary-auth-header", "MPE_NOTARY_AUTH_HEADER"},
	}
	for _, s := range secrets {
		t.Run(s.flag+"/env", func(t *testing.T) {
			t.Setenv(s.env, "from-env")
			got, err := resolveSecret(parsedCmd(t), s.flag)
			require.NoError(t, err)
			require.Equal(t, "from-env", got)
		})
		t.Run(s.flag+"/file", func(t *testing.T) {
			p := writeTempFile(t, t.TempDir(), "secret", []byte("from-file\n"))
			got, err := resolveSecret(parsedCmd(t, "--"+s.flag+"-file", p), s.flag)
			require.NoError(t, err)
			require.Equal(t, "from-file", got)
		})
		t.Run(s.flag+"/flag-overrides-env", func(t *testing.T) {
			t.Setenv(s.env, "from-env")
			got, err := resolveSecret(parsedCmd(t, "--"+s.flag, "from-flag"), s.flag)
			require.NoError(t, err)
			require.Equal(t, "from-flag", got)
		})
		t.Run(s.flag+"/env-overrides-file", func(t *testing.T) {
			t.Setenv(s.env, "from-env")
			p := writeTempFile(t, t.TempDir(), "secret", []byte("from-file"))
			got, err := resolveSecret(parsedCmd(t, "--"+s.flag+"-file", p), s.flag)
			require.NoError(t, err)
			require.Equal(t, "from-env", got)
		})
		t.Run(s.flag+"/unset", func(t *testing.T) {
			got, err := resolveSecret(parsedCmd(t), s.flag)
			require.NoError(t, err)
			require.Empty(t, got)
		})
	}
}

func TestRun_MissingSecretFileExitsThree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope")
	cases := [][]string{
		{"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1", "--s3-access-key-id", "a", "--s3-secret-access-key-file", missing},
		{"--anchor-type", "immudb", "--immudb-host", "h", "--immudb-port", "3323", "--immudb-database", "d",
			"--immudb-username", "u", "--immudb-password-file", missing, "--immudb-public-key", validImmudbKeyPath(t, dir)},
		{"--anchor-type", "s3", "--notary-auth-header-file", missing},
	}
	for _, extra := range cases {
		code, _, stderr := runCmd(t, append(baseArgs(t, dir), extra...))
		require.Equal(t, 3, code)
		require.Contains(t, stderr, "-file")
	}
}

func TestSecretsNeverInHelpOrErrors(t *testing.T) {
	t.Setenv("MPE_IMMUDB_PASSWORD", "sup3rsecret")
	t.Setenv("MPE_S3_SECRET_ACCESS_KEY", "sup3rsecret")
	t.Setenv("MPE_S3_SESSION_TOKEN", "sup3rsecret")
	t.Setenv("MPE_NOTARY_AUTH_HEADER", "Bearer sup3rsecret")
	for _, f := range freshFlags() {
		require.NotContains(t, f.String(), "sup3rsecret")
	}
	dir := t.TempDir()
	code, stdout, stderr := runCmd(t, append(baseArgs(t, dir), "--anchor-type", "bogus"))
	require.Equal(t, 3, code)
	require.NotContains(t, stdout+stderr, "sup3rsecret")
}
