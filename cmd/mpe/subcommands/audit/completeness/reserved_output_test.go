//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
	"github.com/stretchr/testify/require"
)

// The counter-example file is created exclusively before the scan, so a path
// that is taken, or whose directory is missing or unwritable, fails at once
// instead of after hours of scanning, and nothing can take the path in between.
func TestReserveOutputRefusesWhatCannotBeWritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	taken := filepath.Join(dir, "evidence.json")
	require.NoError(t, os.WriteFile(taken, []byte("{\"prior\":true}"), 0o600))
	_, err := reserveOutput(taken)
	require.Error(t, err)
	require.Contains(t, err.Error(), "--output")
	require.Contains(t, err.Error(), "already exists")
	require.Contains(t, err.Error(), "refusing to overwrite")
	got, rerr := os.ReadFile(taken)
	require.NoError(t, rerr)
	require.Equal(t, "{\"prior\":true}", string(got), "prior evidence is untouched")

	_, err = reserveOutput(dir) // a directory is in the way too
	require.Error(t, err)
	require.Contains(t, err.Error(), "already exists")

	_, err = reserveOutput(filepath.Join(dir, "no-such-dir", "out.json"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "--output")

	_, err = reserveOutput(filepath.Join(taken, "out.json")) // parent is a file
	require.Error(t, err)
	require.Contains(t, err.Error(), "--output")

	// An empty file is most likely a leftover from a run that was killed.
	empty := filepath.Join(dir, "empty.json")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	_, err = reserveOutput(empty)
	require.Error(t, err)
	require.Contains(t, err.Error(), "leftover")
}

// testBundle is a minimal valid counter-example bundle holding one root.
func testBundle(rootID string) *notaryv1.VerificationBundle {
	return &notaryv1.VerificationBundle{
		Type: verify.BundleType, SchemaMajor: verify.SupportedSchemaMajor,
		SignedRoots: map[string][]byte{rootID: []byte("envelope-" + rootID)},
	}
}

func TestReservedOutputWriteKeepsTheFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "out.json")
	r, err := reserveOutput(path)
	require.NoError(t, err)
	st, err := os.Stat(path)
	require.NoError(t, err, "the path is held from the moment it is reserved")
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	require.NoError(t, r.Write(testBundle("root-1")))
	r.Discard() // after a successful write this must not remove the evidence

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	back, err := verify.DecodeBundle(data)
	require.NoError(t, err)
	require.Contains(t, back.GetSignedRoots(), "root-1")

	_, err = reserveOutput(path)
	require.Error(t, err, "the written file is prior evidence now")
}

func TestReservedOutputDiscardRemovesTheUnusedPlaceholder(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "out.json")
	r, err := reserveOutput(path)
	require.NoError(t, err)
	r.Discard()
	r.Discard() // idempotent
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), "a scan with no counter-example leaves no file behind")

	var nilR *reservedOutput
	nilR.Discard() // nil-safe
}

// Discard removes only the file it created: if something else took the path in
// the meantime, that is not ours to delete.
func TestReservedOutputDiscardLeavesAReplacedFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "out.json")
	r, err := reserveOutput(path)
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.WriteFile(path, []byte("someone else's"), 0o600))
	r.Discard()
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "someone else's", string(got))
}

// The bundle is built after the scan and written into the reserved file.
func TestWriteCounterExampleUsesTheReservedFile(t *testing.T) {
	t.Parallel()
	root := fakeRoot("root-1", "")
	anchor := &fakeAnchorClient{
		roots: map[int][]scan.EnumeratedRoot{0: {root}},
		refs:  map[string]*notaryv1.AnchorRef{"root-1": s3Ref("x")},
	}
	built := &builtConfig{anchor: anchor, scanCfg: scan.Config{FromTS: 0, ToTS: 1000}}
	path := filepath.Join(t.TempDir(), "out.json")
	r, err := reserveOutput(path)
	require.NoError(t, err)

	require.NoError(t, writeCounterExample(context.Background(), built, r, scan.Finding{Kind: "record-existence", Partition: 0, RootID: "root-1"}))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	back, err := verify.DecodeBundle(data)
	require.NoError(t, err)
	require.Contains(t, back.GetSignedRoots(), "root-1")

	// A failed build writes nothing, and the placeholder is then discarded.
	path2 := filepath.Join(t.TempDir(), "out2.json")
	r2, err := reserveOutput(path2)
	require.NoError(t, err)
	err = writeCounterExample(context.Background(), built, r2, scan.Finding{Kind: "record-existence", Partition: 0, RootID: "root-missing"})
	require.Error(t, err)
	r2.Discard()
	_, err = os.Stat(path2)
	require.True(t, os.IsNotExist(err))
}

// Through Run: a taken --output stops the command before any scan work, and an
// output reserved for a scan that then fails is not left behind.
func TestRunReservesOutputBeforeTheScanAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	notaryKey, key := validNotaryKeyPath(t, dir), validImmudbKeyPath(t, dir)
	args := func(out string) []string {
		return []string{
			"--partitions", "0", "--from-ts", "0", "--to-ts", "1796100000000",
			"--notary-public-key", notaryKey, "--notary-url", "https://127.0.0.1:1",
			"--anchor-type", "immudb", "--immudb-host", "127.0.0.1", "--immudb-port", "1",
			"--immudb-database", "d", "--immudb-username", "u", "--immudb-password", "p",
			"--immudb-public-key", key, "--immudb-allow-insecure", "--http-timeout", "2s",
			"--output", out,
		}
	}

	taken := filepath.Join(dir, "taken.json")
	require.NoError(t, os.WriteFile(taken, []byte("{}"), 0o600))
	code, _, stderr := runCmd(t, args(taken))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "already exists")
	require.NotContains(t, stderr, "login request failed", "refused before the scan reached the anchor")

	fresh := filepath.Join(dir, "fresh.json")
	code, _, stderr = runCmd(t, args(fresh))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "login request failed", "the scan itself failed: %s", stderr)
	_, err := os.Stat(fresh)
	require.True(t, os.IsNotExist(err), "a failed scan leaves no placeholder")

	code, _, stderr = runCmd(t, args(filepath.Join(dir, "no-such-dir", "out.json")))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "--output")
	require.NotContains(t, stderr, "login request failed")
}

// A default (lazy) output touches nothing until a bundle is written, and then
// creates the file exclusively: it never overwrites and never follows a symlink.
func TestLazyOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	path := filepath.Join(dir, "never.json")
	l := lazyOutput(path)
	l.Discard()
	_, err := os.Stat(path)
	require.True(t, os.IsNotExist(err), "no file until a counter-example is written")

	path = filepath.Join(dir, "lazy.json")
	l = lazyOutput(path)
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), "nothing is created at reservation time")
	require.NoError(t, l.Write(testBundle("root-1")))
	l.Discard()
	st, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	// No overwrite of prior evidence.
	err = lazyOutput(path).Write(testBundle("root-1"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "already exists")

	// No symlink following, even a dangling one.
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "link.json")
	require.NoError(t, os.Symlink(target, link))
	require.Error(t, lazyOutput(link).Write(testBundle("root-1")))
	_, err = os.Stat(target)
	require.True(t, os.IsNotExist(err), "the symlink target must not be created")
}
