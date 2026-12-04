//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/manetu/policyengine/internal/audit/scan"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

func s3Args(t *testing.T, dir string, extra ...string) []string {
	t.Helper()
	args := []string{
		"--partitions", "0",
		"--notary-public-key", validNotaryKeyPath(t, dir),
		"--notary-url", "https://notary.example.internal",
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
		"--s3-access-key-id", "k", "--s3-secret-access-key", "s",
	}
	return append(args, extra...)
}

func buildFrom(t *testing.T, args []string) (*builtConfig, error) {
	t.Helper()
	var captured *cli.Command
	cmd := &cli.Command{
		Name: "completeness", Flags: freshFlags(),
		Action: func(_ context.Context, c *cli.Command) error { captured = c; return nil },
	}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"completeness"}, args...)))
	return buildConfig(context.Background(), captured)
}

// writeCheckpoint runs a checkpointed scan over [from, to) so a real checkpoint
// file exists. The anchor is empty, so the scan itself ends with an error (no
// partition count can be learned); only the checkpoint it leaves behind matters.
func writeCheckpoint(t *testing.T, path string, from, to int64) {
	t.Helper()
	ck, err := scan.NewCheckpoint(scan.CheckpointOptions{Path: path})
	require.NoError(t, err)
	notary, err := scan.NewNotaryClient(scan.NotaryConfig{BaseURL: "https://notary.example.internal"})
	require.NoError(t, err)
	pub, _ := genKeyPair(t)
	keys, err := auditverify.NewKeyring(pub)
	require.NoError(t, err)
	_, err = scan.Scan(context.Background(), scan.Config{
		Partitions: []int{0}, FromTS: from, ToTS: to,
		Anchor: &fakeAnchorClient{}, Notary: notary, NotaryPubKey: keys, Checkpoint: ck,
	})
	require.Error(t, err)
	require.FileExists(t, path)
}

func TestBuildConfig_ResumeRequiresCheckpoint(t *testing.T) {
	dir := t.TempDir()
	_, err := buildFrom(t, s3Args(t, dir, "--last", "1h", "--resume"))
	require.ErrorContains(t, err, "--resume requires --checkpoint")
	_, err = buildFrom(t, s3Args(t, dir, "--last", "1h", "--checkpoint-interval", "5s"))
	require.ErrorContains(t, err, "--checkpoint-interval requires --checkpoint")
}

func TestBuildConfig_CheckpointRefusesExistingFileWithoutResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.ckpt")
	writeCheckpoint(t, path, 1000, 2000)
	_, err := buildFrom(t, s3Args(t, dir, "--from-ts", "1000", "--to-ts", "2000", "--checkpoint", path))
	require.ErrorContains(t, err, "refusing to overwrite")
}

func TestBuildConfig_ResumeTakesWindowFromCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.ckpt")
	writeCheckpoint(t, path, 1_700_000_000_000, 1_700_000_900_000)

	built, err := buildFrom(t, s3Args(t, dir, "--checkpoint", path, "--resume"))
	require.NoError(t, err)
	assert.Equal(t, int64(1_700_000_000_000), built.scanCfg.FromTS)
	assert.Equal(t, int64(1_700_000_900_000), built.scanCfg.ToTS)
	assert.True(t, built.resume)
	assert.NotNil(t, built.scanCfg.Checkpoint)

	// An explicit window is honoured as given (Scan then insists it matches).
	built, err = buildFrom(t, s3Args(t, dir, "--checkpoint", path, "--resume", "--from-ts", "1700000000000", "--to-ts", "1700000900001"))
	require.NoError(t, err)
	assert.Equal(t, int64(1_700_000_900_001), built.scanCfg.ToTS)
}

func TestBuildConfig_ResumeMissingCheckpointFails(t *testing.T) {
	dir := t.TempDir()
	_, err := buildFrom(t, s3Args(t, dir, "--checkpoint", filepath.Join(dir, "nope"), "--resume"))
	require.ErrorContains(t, err, "--resume")
}

func TestRun_ResumeWithUnreachableAnchorExitsThree(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.ckpt")
	writeCheckpoint(t, path, 1_700_000_000_000, 1_700_000_900_000)

	// A resumed run against an unreachable anchor still fails as configuration
	// or infrastructure (exit 3), never a clean result.
	code, stdout, stderr := runCmd(t, s3Args(t, dir, "--checkpoint", path, "--resume", "--s3-endpoint", "http://127.0.0.1:1", "--s3-allow-insecure", "--s3-path-style", "--http-timeout", "1s", "--progress", "none"))
	assert.Equal(t, 3, code, "stdout=%q stderr=%q", stdout, stderr)
}

func TestPrintResult_ResumedIsLabelledAndListsSegments(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{
		VerdictTier: "s3:provider-trusted-worm", PartitionsWalked: 2, RootsWalked: 9, LeavesCensused: 90,
		ContentVerified: true, Resumed: true, CheckpointPath: "day.ckpt",
		Segments: []scan.Segment{
			{Run: 1, StartedMs: 1_700_000_000_000, Outcome: scan.SegmentInterrupted, FindingsOut: "run1.ndjson"},
			{Run: 2, StartedMs: 1_700_000_100_000, Outcome: scan.SegmentComplete, FindingsOut: "run2.ndjson"},
		},
		Partitions: []scan.PartitionSummary{
			{Partition: 0, RootsWalked: 5, ResumedFrom: &scan.Boundary{RootID: "root-3", NotaryTsTo: 4000}},
			{Partition: 1, RootsWalked: 4, Restored: true},
		},
	})
	out := buf.String()
	assert.Contains(t, out, "RESUMED scan (checkpoint day.ckpt)")
	assert.Contains(t, out, "run 1: started")
	assert.Contains(t, out, "interrupted, findings stream run1.ndjson")
	assert.Contains(t, out, "run 2: started")
	assert.Contains(t, out, "this run, findings stream run2.ndjson")
	assert.Contains(t, out, "resumed after root root-3, notary_ts_to=4000")
	assert.Contains(t, out, "carried over from the checkpoint")
	assert.Contains(t, out, "RESULT: OK (exit 0)", "the RESULT line stays script-parseable")

	var plain bytes.Buffer
	printResult(&plain, scan.Result{VerdictTier: "t", ContentVerified: true})
	assert.NotContains(t, plain.String(), "RESUMED")
}

func TestPrintJSONResult_CarriesResumeFields(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	built := &builtConfig{}
	r := scan.Result{
		ContentVerified: true, Resumed: true, CheckpointPath: "day.ckpt",
		Segments:   []scan.Segment{{Run: 1, Outcome: scan.SegmentInterrupted}, {Run: 2, Outcome: scan.SegmentComplete}},
		Partitions: []scan.PartitionSummary{{Partition: 0, ResumedFrom: &scan.Boundary{RootID: "r3", NotaryTsTo: 4000}}, {Partition: 1, Restored: true}},
	}
	require.NoError(t, printJSONResult(&buf, built, r, ""))
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &out))
	assert.Equal(t, true, out["resumed"])
	assert.Equal(t, "day.ckpt", out["checkpoint"])
	assert.Len(t, out["segments"], 2)
	parts := out["partitions"].([]interface{})
	assert.Equal(t, "r3", parts[0].(map[string]interface{})["resumed_after_root"])
	assert.Equal(t, true, parts[1].(map[string]interface{})["restored"])
}
