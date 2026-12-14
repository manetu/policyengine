//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tickClock is a deterministic clock that advances by step on every reading.
func tickClock(step time.Duration) func() time.Time {
	var n atomic.Int64
	base := time.Unix(1_700_000_000, 0)
	return func() time.Time { return base.Add(time.Duration(n.Add(1)) * step) }
}

func ckSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCheckpointNilReceiverIsSafe(t *testing.T) {
	var c *Checkpoint
	c.freeze()
	c.reset()
	assert.Equal(t, "", c.Path())
	assert.False(t, c.Resumed())
	assert.False(t, c.due(0))
	assert.NoError(t, c.WriteErr())
	assert.NoError(t, c.record(PartitionCheckpoint{}, true))
	assert.NoError(t, c.finish(true))
	_, ok := c.prior(0)
	assert.False(t, ok)
	_, _, ok = c.Window()
	assert.False(t, ok)
}

func TestCheckpointPathAndEmptyPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ck.json")
	ck := newCK(t, path, false)
	assert.Equal(t, path, ck.Path())

	_, err := NewCheckpoint(CheckpointOptions{})
	require.ErrorContains(t, err, "path is empty")
}

func TestCheckpointNewStatFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "plain")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	// A path beneath a regular file cannot be stat'ed (ENOTDIR, not ENOENT).
	_, err := NewCheckpoint(CheckpointOptions{Path: filepath.Join(file, "ck.json")})
	require.ErrorContains(t, err, "--checkpoint")
}

func TestCheckpointFreezeStopsRecordingButFinishStillWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ck.json")
	ck, err := NewCheckpoint(CheckpointOptions{Path: path, Interval: time.Nanosecond, Now: tickClock(time.Second)})
	require.NoError(t, err)
	require.NoError(t, ck.begin(checkpointFingerprint{ToTS: 10}))

	ck.freeze()
	require.NoError(t, ck.record(PartitionCheckpoint{Partition: 3, RootsWalked: 9}, true))
	require.NoError(t, ck.finish(false))

	resumed := newCK(t, path, true)
	_, ok := resumed.prior(3)
	assert.False(t, ok, "a frozen checkpoint records no further progress")
	require.Len(t, resumed.priorSegs, 1)
	assert.Equal(t, SegmentInterrupted, resumed.priorSegs[0].Outcome)
}

func TestCheckpointResetDropsRunProgressKeepsLoaded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ck.json")
	ck, err := NewCheckpoint(CheckpointOptions{Path: path, Interval: time.Nanosecond, Now: tickClock(time.Second)})
	require.NoError(t, err)
	require.NoError(t, ck.begin(checkpointFingerprint{ToTS: 10}))
	require.NoError(t, ck.record(PartitionCheckpoint{Partition: 1, RootsWalked: 2}, true))
	require.NoError(t, ck.finish(true))

	resumed := newCK(t, path, true)
	require.NoError(t, resumed.begin(checkpointFingerprint{ToTS: 10}))
	require.NoError(t, resumed.record(PartitionCheckpoint{Partition: 2, RootsWalked: 5}, true))
	require.Contains(t, resumed.live, 2)

	resumed.lastRecord[2] = time.Now()
	resumed.reset()
	assert.NotContains(t, resumed.live, 2, "this run's progress is discarded")
	assert.Contains(t, resumed.live, 1, "state loaded from the file stays")
	assert.Empty(t, resumed.lastRecord)
	assert.True(t, resumed.dirty)
}

func TestCheckpointRecordHonoursInterval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ck.json")
	now := time.Unix(1_700_000_000, 0)
	ck, err := NewCheckpoint(CheckpointOptions{Path: path, Interval: time.Hour, Now: func() time.Time { return now }})
	require.NoError(t, err)
	require.NoError(t, ck.begin(checkpointFingerprint{ToTS: 10}))

	require.NoError(t, ck.record(PartitionCheckpoint{Partition: 0, RootsWalked: 1}, true))
	// Inside the interval and not forced: nothing is stored.
	require.NoError(t, ck.record(PartitionCheckpoint{Partition: 0, RootsWalked: 2}, false))
	assert.Equal(t, 1, ck.live[0].RootsWalked)

	now = now.Add(2 * time.Hour)
	require.NoError(t, ck.record(PartitionCheckpoint{Partition: 0, RootsWalked: 3}, false))
	assert.Equal(t, 3, ck.live[0].RootsWalked)
}

func TestCheckpointBeginStatFailure(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	path := filepath.Join(sub, "ck.json")
	ck, err := NewCheckpoint(CheckpointOptions{Path: path})
	require.NoError(t, err, "a path that does not exist yet is fine")
	// Between opening and the first write, a regular file takes the place of
	// the directory: the path can no longer be stat'ed.
	require.NoError(t, os.WriteFile(sub, []byte("x"), 0o600))
	err = ck.begin(checkpointFingerprint{ToTS: 10})
	require.ErrorContains(t, err, "--checkpoint")
}

func TestCheckpointBeginRefusesAppearedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ck.json")
	ck := newCK(t, path, false)
	require.NoError(t, os.WriteFile(path, []byte("other output"), 0o600))
	err := ck.begin(checkpointFingerprint{ToTS: 10})
	require.ErrorContains(t, err, "appeared after it was opened")
}

func TestCheckpointSyncFindingsFailureBlocksWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ck.json")
	ck := newCK(t, path, false)
	ck.syncFindings = func() error { return errors.New("disk full") }
	err := ck.begin(checkpointFingerprint{ToTS: 10})
	require.ErrorContains(t, err, "making findings durable")
	require.ErrorContains(t, ck.WriteErr(), "disk full")
	_, statErr := os.Stat(path)
	assert.True(t, os.IsNotExist(statErr), "no checkpoint is written ahead of its findings")

	ck.syncFindings = nil
	require.NoError(t, ck.finish(true))
	assert.NoError(t, ck.WriteErr())
}

func TestCheckpointWriteFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	// The target is an existing non-empty directory: the rename onto it fails.
	path := filepath.Join(dir, "ck.json")
	ck := newCK(t, path, false)
	require.NoError(t, os.Mkdir(path, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(path, "keep"), []byte("x"), 0o600))
	ck.hasFP, ck.dirty = true, true
	err := ck.writeLocked()
	require.ErrorContains(t, err, "writing checkpoint")
	require.Error(t, ck.WriteErr())
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()

	path := filepath.Join(dir, "out")
	require.NoError(t, writeFileAtomic(path, []byte("one")))
	require.NoError(t, writeFileAtomic(path, []byte("two")))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "two", string(got))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// No temp files are left behind after success.
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1)

	// The directory does not exist: the temp file cannot be created.
	require.Error(t, writeFileAtomic(filepath.Join(dir, "missing", "out"), []byte("x")))

	// The target is a non-empty directory: the rename fails and the temp file
	// is cleaned up.
	target := filepath.Join(dir, "dirtarget")
	require.NoError(t, os.Mkdir(target, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600))
	require.Error(t, writeFileAtomic(target, []byte("x")))
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), ".tmp-", "temp file leaked")
	}
}

func TestReadCheckpointErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}

	_, err := readCheckpoint(filepath.Join(dir, "absent"))
	require.ErrorContains(t, err, "cannot read checkpoint")

	// A directory opens but cannot be read.
	_, err = readCheckpoint(dir)
	require.ErrorContains(t, err, "cannot read checkpoint")

	_, err = readCheckpoint(write("garbage", "not json"))
	require.ErrorContains(t, err, "is not valid")

	// A file with no body cannot be compacted.
	_, err = readCheckpoint(write("nobody", `{"sha256":"abc"}`))
	require.ErrorContains(t, err, "is not valid")

	_, err = readCheckpoint(write("badsum", `{"body":{"version":1},"sha256":"abc"}`))
	require.ErrorContains(t, err, "integrity check")

	// A correctly checksummed file in a format this build does not read.
	path := filepath.Join(dir, "ck.json")
	ck := newCK(t, path, false)
	require.NoError(t, ck.begin(checkpointFingerprint{ToTS: 10}))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var f checkpointFile
	require.NoError(t, json.Unmarshal(raw, &f))
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(f.Body, &body))
	body["version"] = CheckpointVersion + 1
	nb, err := json.Marshal(body)
	require.NoError(t, err)
	f.Body = nb
	f.SHA256 = ckSHA256Hex(nb)
	out, err := json.Marshal(f)
	require.NoError(t, err)
	_, err = readCheckpoint(write("future", string(out)))
	require.ErrorContains(t, err, "format version")
}

func TestCompareFingerprintsAndEqualInts(t *testing.T) {
	base := checkpointFingerprint{FromTS: 1, ToTS: 2, AnchorTier: "s3", Target: "t", Partitions: []int{0, 1}}
	require.NoError(t, compareFingerprints(base, base))

	mut := func(f func(*checkpointFingerprint)) checkpointFingerprint {
		c := base
		c.Partitions = append([]int(nil), base.Partitions...)
		f(&c)
		return c
	}
	cases := map[string]checkpointFingerprint{
		"window":          mut(func(c *checkpointFingerprint) { c.ToTS = 3 }),
		"anchor tier":     mut(func(c *checkpointFingerprint) { c.AnchorTier = "immudb" }),
		"target":          mut(func(c *checkpointFingerprint) { c.Target = "u" }),
		"skip-content":    mut(func(c *checkpointFingerprint) { c.SkipContent = true }),
		"all partitions":  mut(func(c *checkpointFingerprint) { c.AllPartitions = true }),
		"partition set":   mut(func(c *checkpointFingerprint) { c.Partitions[1] = 5 }),
		"partition count": mut(func(c *checkpointFingerprint) { c.Partitions = c.Partitions[:1] }),
		"max head age":    mut(func(c *checkpointFingerprint) { c.MaxHeadAgeMs = 5000 }),
		"max anchor lag":  mut(func(c *checkpointFingerprint) { c.MaxAnchorDelayMs = 5000 }),
	}
	for name, cur := range cases {
		assert.Error(t, compareFingerprints(base, cur), name)
	}

	assert.Contains(t, boundText(0), "no limit")
	assert.Equal(t, "1s", boundText(1000))
	assert.False(t, equalInts([]int{1, 2}, []int{1, 3}))
	assert.True(t, equalInts(nil, nil))
}
