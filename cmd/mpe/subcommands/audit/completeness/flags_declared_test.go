//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// flagReads matches the way this package reads a flag from the command.
var flagReads = regexp.MustCompile(`cmd\.(?:String|Bool|IsSet|StringSlice)\("([a-z0-9-]+)"\)`)

// TestEveryFlagTheCodeReadsIsDeclared fails when the code reads a flag that is
// not in Flags. An undeclared flag is read as empty and cannot be passed on the
// command line ("flag provided but not defined"), so a feature built on it is
// silently unusable even though its tests and docs exist.
func TestEveryFlagTheCodeReadsIsDeclared(t *testing.T) {
	t.Parallel()
	declared := map[string]bool{}
	for _, f := range Flags {
		for _, n := range f.Names() {
			declared[n] = true
		}
	}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var undeclared []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file) // #nosec G304 -- fixed glob in the package directory
		require.NoError(t, err)
		for _, m := range flagReads.FindAllStringSubmatch(string(src), -1) {
			if !declared[m[1]] {
				undeclared = append(undeclared, file+": --"+m[1])
			}
		}
	}
	require.Empty(t, undeclared, "flags read by the code but missing from Flags")
}

func TestReportAndFindingsFlagsAreAcceptedAndValidated(t *testing.T) {
	t.Parallel()
	// Each flag must parse (runCmd fails the test on a parse error); the run then
	// stops at the first missing required option, proving the flag was accepted.
	for _, args := range [][]string{
		{"--from-ts", "0", "--to-ts", "1796100000000", "--format", "json"},
		{"--from-ts", "0", "--to-ts", "1796100000000", "--findings-out", filepath.Join(t.TempDir(), "f.ndjson")},
		{"--from-ts", "0", "--to-ts", "1796100000000", "--max-findings-in-memory", "5"},
	} {
		code, _, stderr := runCmd(t, args)
		require.Equal(t, 3, code, args)
		require.Equal(t, "Error: --notary-public-key is required", strings.SplitN(stderr, "\n", 2)[0], args)
	}
}

func TestInvalidReportOptionsExitThree(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ flag, val, msg string }{
		{"--format", "xml", "invalid --format"},
		{"--max-findings-in-memory", "abc", "max-findings-in-memory"},
		{"--max-findings-in-memory", "-1", "max-findings-in-memory"},
	} {
		code, _, stderr := runCmd(t, append(baseArgs(t, t.TempDir()), "--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
			"--s3-access-key-id", "ak", "--s3-secret-access-key", "sk", c.flag, c.val))
		require.Equal(t, 3, code, c.flag)
		require.Contains(t, stderr, c.msg, c.flag)
	}
}
