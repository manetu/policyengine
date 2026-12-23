//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	"github.com/stretchr/testify/assert"
)

// These tests run the CLI over complete verification bundles built by Manetu's
// producer, not by this repository's Go code. Each case's expected.json entry
// holds the stdout and exit code recorded when it was generated. Asserting both
// here means the build fails if the Go verifier drifts from the producer on the
// envelope and PAE encoding, the positioned-leaf and Merkle layouts, the immudb
// entry hash and ALH, or the s3 content digest.
//
// The fixtures are regenerated only when the bundle format changes intentionally;
// see testdata/backend-golden/README.md.

const backendGoldenDir = "testdata/backend-golden"

type backendGoldenCase struct {
	Args     []string `json:"args"`
	ExitCode int      `json:"exit_code"`
	Stdout   string   `json:"stdout"`
	Stderr   string   `json:"stderr"`
}

type backendGoldenExpected struct {
	TrustedNow int64                        `json:"trusted_now"`
	Cases      map[string]backendGoldenCase `json:"cases"`
}

func loadBackendGolden(t *testing.T) backendGoldenExpected {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(backendGoldenDir, "expected.json"))
	require.NoError(t, err)
	var exp backendGoldenExpected
	require.NoError(t, json.Unmarshal(raw, &exp))
	return exp
}

// backendGoldenRequiredCases is the minimum scenario coverage the golden suite
// requires; the fixture set may grow, but may not silently shrink.
var backendGoldenRequiredCases = []string{
	"verified", "tampered-record", "tampered-root", "unsealed",
	"set-verified", "set-tampered", "set-heartbeat",
	"sha256-chain", "edge-large-values",
	"duplicate-same-hash", "duplicate-different-hash",
	"immudb-verified", "immudb-mismatched-root",
	"s3-verified", "s3-consistency-only-refused", "s3-mismatched-root",
}

func TestBackendGoldenFixturesExist(t *testing.T) {
	t.Parallel()

	exp := loadBackendGolden(t)
	for _, name := range backendGoldenRequiredCases {
		_, ok := exp.Cases[name]
		require.True(t, ok, "expected.json is missing required case %q", name)
		_, err := os.Stat(filepath.Join(backendGoldenDir, name, "bundle.mpeb"))
		require.NoError(t, err, "case %q has no bundle.mpeb", name)
	}
	for _, f := range []string{"notary-public-key.pem", "immudb-public-key.pem"} {
		_, err := os.Stat(filepath.Join(backendGoldenDir, f))
		require.NoError(t, err)
	}
}

func TestBackendGoldenBundlesMatchRecordedVerdicts(t *testing.T) {
	requireGoldenKeyParses(t, backendGoldenDir)
	t.Parallel()

	exp := loadBackendGolden(t)
	names := make([]string, 0, len(exp.Cases))
	for name := range exp.Cases {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		c := exp.Cases[name]
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			args := []string{
				"--bundle", filepath.Join(backendGoldenDir, name, "bundle.mpeb"),
				"--public-key", filepath.Join(backendGoldenDir, "notary-public-key.pem"),
				"--trusted-now", strconv.FormatInt(exp.TrustedNow, 10),
			}
			for _, a := range c.Args {
				if strings.HasSuffix(a, ".pem") {
					a = filepath.Join(backendGoldenDir, a)
				}
				args = append(args, a)
			}

			code, stdout, stderr := runCmd(t, args)
			require.Equal(t, c.ExitCode, code, "exit code differs from the recorded one; stdout:\n%s\nstderr:\n%s", stdout, stderr)
			if c.Stderr != "" {
				require.Contains(t, stderr, strings.TrimSpace(c.Stderr))
			}
			require.Equal(t, goldenVerdicts(c.Stdout), goldenVerdicts(stdout), "verdict lines differ from the recorded ones")
		})
	}
}

// goldenVerdicts reduces verifier output to its verdicts, which this verifier
// and the recorded output must agree on, and drops the wording each chooses for
// itself (details, hashes, counts, notes, the headline and the RESULT line):
//
//   - one "Record <id>: <STATUS>" line per bundled record, in order;
//   - the root-signature verdict (OK, MISSING, or a failure);
//   - the chain-continuity verdict;
//   - the verdict word of the immudb and s3 anchor lines.
func goldenVerdicts(out string) []string {
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "Record "):
			head, _, _ := strings.Cut(l, " (")
			keep = append(keep, head)
		case strings.HasPrefix(l, "Root signature: "):
			v, _, _ := strings.Cut(strings.TrimPrefix(l, "Root signature: "), " (")
			if v != "OK" && v != "MISSING" {
				v = "NOT OK" // the recorded FAILED and this verifier's TAMPERED both mean a root was rejected
			}
			keep = append(keep, "Root signature: "+v)
		case strings.HasPrefix(l, "Chain continuity: "), strings.HasPrefix(l, "immudb anchor: "), strings.HasPrefix(l, "s3 anchor: "):
			label, _, _ := strings.Cut(l, " — ")
			label, _, _ = strings.Cut(label, " (")
			keep = append(keep, label)
		}
	}
	return keep
}

// requireGoldenKeyParses fails the test if the checked-in notary key in dir is
// not one this verifier accepts (ML-DSA-87), so a regressed or stale fixture
// fails loudly instead of letting the backend-agreement tests pass vacuously.
func requireGoldenKeyParses(t *testing.T, dir string) {
	t.Helper()
	pemBytes, err := os.ReadFile(filepath.Join(dir, "notary-public-key.pem"))
	require.NoError(t, err)
	_, err = auditverify.ParsePublicKey(string(pemBytes))
	require.NoError(t, err, "backend-golden notary key must be an ML-DSA-87 key")
}

// The README says the golden notary key is publicly derivable from a stated
// seed, which is what shows it is not a production key. Hold it to that.
func TestBackendGoldenNotaryKeyIsDerivedFromThePublishedSeed(t *testing.T) {
	seed := sha256.Sum256([]byte("manetu-synthetic-golden-bundle-key:notary"))
	derived, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed[:])
	require.NoError(t, err)

	pemBytes, err := os.ReadFile(filepath.Join(backendGoldenDir, "notary-public-key.pem"))
	require.NoError(t, err)
	parsed, err := auditverify.ParsePublicKey(string(pemBytes))
	require.NoError(t, err)
	pub, ok := parsed.(*mldsa.PublicKey)
	require.True(t, ok, "the golden notary key must be ML-DSA-87")
	assert.Equal(t, derived.PublicKey().Bytes(), pub.Bytes(), "the checked-in key must be the one the README says is derived from the seed")
}
