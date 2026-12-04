//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// loadedFingerprint returns the fingerprint recorded in the checkpoint file at
// path, as a resumed scan reads it.
func loadedFingerprint(t *testing.T, path string) checkpointFingerprint {
	t.Helper()
	ck := newCK(t, path, true)
	require.NotNil(t, ck.loadedFP, "the checkpoint recorded no fingerprint")
	return *ck.loadedFP
}

const (
	ckRoots  = 8
	ckLeaves = 2
	ckToTS   = 100_000
)

// buildCheckpointChain builds partition 0 with ckRoots chained batches of
// ckLeaves leaves (notary_ts_to 1000, 2000, ...), root ids "c-<i>".
func buildCheckpointChain(t *testing.T) (testKeyPair, *fakeAnchorClient, *fakeNotaryServer) {
	t.Helper()
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	var prevID string
	var prevHash []byte
	for i := 0; i < ckRoots; i++ {
		id := fmt.Sprintf("c-%d", i)
		b := buildBatch(t, kp, 0, 1, int64(i*ckLeaves), ckLeaves, int64(1000*(i+1)), prevID, prevHash)
		anchor.windows[0] = append(anchor.windows[0], rootAs(id, b.root))
		ns.leaves[id] = b.leaves
		prevID = id
		prevHash = b.root.hash()
	}
	anchor.heads[0] = &AnchorPointer{RootID: prevID, ToSeq: int64(ckRoots*ckLeaves - 1), NotaryTsTo: int64(1000 * ckRoots)}
	return kp, anchor, ns
}

func ckConfig(kp testKeyPair, anchor AnchorClient, ns *fakeNotaryServer, ck *Checkpoint) Config {
	return Config{
		Partitions: []int{0}, FromTS: 0, ToTS: ckToTS,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
		RootConcurrency: 1, Checkpoint: ck,
	}
}

func newCK(t *testing.T, path string, resume bool) *Checkpoint {
	t.Helper()
	ck, err := NewCheckpoint(CheckpointOptions{Path: path, Resume: resume, Interval: time.Hour})
	require.NoError(t, err)
	return ck
}

// failingAnchor makes VerifyAnchorProof fail with an infrastructure error at
// one root, interrupting the scan there.
type failingAnchor struct {
	*fakeAnchorClient
	at    string
	calls atomic.Int64
}

func (f *failingAnchor) VerifyAnchorProof(ctx context.Context, r EnumeratedRoot, k interface{}) (AnchorProofResult, error) {
	f.calls.Add(1)
	if r.RootID == f.at {
		return AnchorProofResult{}, errors.New("simulated outage")
	}
	return f.fakeAnchorClient.VerifyAnchorProof(ctx, r, k)
}

// interrupt runs a checkpointed scan that fails at root "c-5" and returns the
// checkpoint path.
func interrupt(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	_, err := Scan(context.Background(), ckConfig(kp, &failingAnchor{fakeAnchorClient: anchor, at: "c-5"}, ns, newCK(t, path, false)))
	require.Error(t, err)
	return path
}

func TestCheckpointRecordsLastFullyVerifiedRoot(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)

	ck := newCK(t, path, true)
	pc, ok := ck.prior(0)
	require.True(t, ok)
	assert.False(t, pc.Done)
	require.NotNil(t, pc.Boundary)
	// RootConcurrency 1 verifies a root once the next is submitted, so the
	// failure at c-5 leaves c-3 as the last root whose records were verified.
	assert.Equal(t, "c-3", pc.Boundary.RootID)
	assert.Equal(t, int64(4000), pc.Boundary.NotaryTsTo)
	assert.Equal(t, uint64(4*ckLeaves-1), pc.Boundary.ToSeq)
	assert.Equal(t, auditcore.B64URLEncode(anchor.windows[0][3].Root.RootHash), pc.Boundary.RootHashB64)
	assert.Equal(t, 4, pc.RootsWalked)
	assert.Equal(t, 4*ckLeaves, pc.LeavesCensused)
	require.Len(t, ck.priorSegs, 1)
	assert.Equal(t, SegmentInterrupted, ck.priorSegs[0].Outcome)
}

func TestResumedScanMatchesFullRun(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	full, err := Scan(context.Background(), ckConfig(kp, anchor, ns, nil))
	require.NoError(t, err)
	require.Equal(t, 0, full.ExitCode, "%+v", full.Findings)

	path := interrupt(t, kp, anchor, ns)
	counting := &failingAnchor{fakeAnchorClient: anchor, at: "never"}
	res, err := Scan(context.Background(), ckConfig(kp, counting, ns, newCK(t, path, true)))
	require.NoError(t, err)

	assert.Equal(t, full.ExitCode, res.ExitCode)
	assert.Equal(t, full.RootsWalked, res.RootsWalked)
	assert.Equal(t, full.LeavesCensused, res.LeavesCensused)
	assert.Equal(t, full.RecordsContentVerified, res.RecordsContentVerified)
	assert.Equal(t, full.NonLeafOffsets, res.NonLeafOffsets)
	assert.Equal(t, full.FindingsTotal, res.FindingsTotal)
	assert.Equal(t, full.Partitions[0].RootsWalked, res.Partitions[0].RootsWalked)

	// Only the roots after the boundary had their anchor proof checked again.
	assert.EqualValues(t, ckRoots-4, counting.calls.Load())

	assert.True(t, res.Resumed)
	require.Len(t, res.Segments, 2)
	assert.Equal(t, SegmentInterrupted, res.Segments[0].Outcome)
	assert.Equal(t, 2, res.Segments[1].Run)
	require.NotNil(t, res.Partitions[0].ResumedFrom)
	assert.Equal(t, "c-3", res.Partitions[0].ResumedFrom.RootID)
	assert.False(t, full.Resumed)
}

func TestResumeKeepsFindingsFromEarlierRun(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	// A record sealed under c-1 is gone: a finding in the part of the window
	// the first run covers.
	gone := ns.leaves["c-1"][0].ID
	ns.existence[gone] = RecordExistenceRow{ID: gone, Found: false}

	full, err := Scan(context.Background(), ckConfig(kp, anchor, ns, nil))
	require.NoError(t, err)
	require.Equal(t, 2, full.ExitCode)
	require.Equal(t, 1, full.FindingsTotal)

	path := interrupt(t, kp, anchor, ns)
	res, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode, "a finding from an earlier run must still fail the resumed scan")
	assert.Equal(t, 1, res.FindingsTotal, "counted once, not re-raised and not dropped")
	assert.Equal(t, full.FindingsByKind, res.FindingsByKind)
	assert.Empty(t, res.Findings, "the earlier run's finding is counted, its detail lives in that run's stream")
}

func TestResumeFindsFindingAfterBoundary(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)
	gone := ns.leaves["c-6"][1].ID
	ns.existence[gone] = RecordExistenceRow{ID: gone, Found: false}

	res, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	require.Len(t, res.Findings, 1)
	assert.Equal(t, KindRecordExistence, res.Findings[0].Kind)
	assert.Equal(t, "c-6", res.Findings[0].RootID)
}

func TestResumeDetectsChangedBoundaryRoot(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)

	// The boundary root is replaced after the first run: same id, other hash.
	boundary := anchor.windows[0][3]
	anchor.windows[0][3] = resigned(kp, boundary, func(r *notaryv1.SignedRoot) { r.RootHash = kp.digest([]byte("tampered")) })

	res, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	var boundaryFinding bool
	for _, f := range res.Findings {
		if f.Kind == "chain" && f.RootID == "c-3" && strings.Contains(f.Detail, "no longer matches") {
			boundaryFinding = true
		}
	}
	assert.True(t, boundaryFinding, "%+v", res.Findings)
}

func TestResumeDetectsDeletedBoundaryRoot(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)
	anchor.indexHidden["c-3"] = true

	res, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	var hit bool
	for _, f := range res.Findings {
		if f.Kind == "chain" && strings.Contains(f.Detail, "checkpoint boundary root") {
			hit = true
		}
	}
	assert.True(t, hit, "%+v", res.Findings)
}

func TestResumeDetectsBrokenLinkAfterBoundary(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)
	// The root after the boundary no longer names the boundary's hash.
	next := anchor.windows[0][4]
	anchor.windows[0][4] = resigned(kp, next, func(r *notaryv1.SignedRoot) { r.PrevRootHash = kp.digest([]byte("wrong")) })

	res, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	var chain bool
	for _, f := range res.Findings {
		chain = chain || (f.Kind == "chain" && f.RootID == "c-4")
	}
	assert.True(t, chain, "%+v", res.Findings)
}

func TestResumeOfCompletedCheckpointReusesPartitions(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	first, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, false)))
	require.NoError(t, err)
	require.Equal(t, 0, first.ExitCode)
	assert.False(t, first.Resumed)
	require.Len(t, first.Segments, 1)
	assert.Equal(t, SegmentComplete, first.Segments[0].Outcome)

	counting := &failingAnchor{fakeAnchorClient: anchor, at: "never"}
	res, err := Scan(context.Background(), ckConfig(kp, counting, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.EqualValues(t, 0, counting.calls.Load(), "a finished partition is not scanned again")
	assert.True(t, res.Partitions[0].Restored)
	assert.Equal(t, first.RootsWalked, res.RootsWalked)
	assert.Equal(t, first.LeavesCensused, res.LeavesCensused)
	assert.Equal(t, first.Partitions[0].HeadOutsideWindow, res.Partitions[0].HeadOutsideWindow)
	require.Len(t, res.Segments, 2)
}

func TestCheckpointedScanWithFindingsKeepsThemAcrossDonePartition(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	gone := ns.leaves["c-2"][0].ID
	ns.existence[gone] = RecordExistenceRow{ID: gone, Found: false}
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	first, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, false)))
	require.NoError(t, err)
	require.Equal(t, 2, first.ExitCode)

	res, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 2, res.ExitCode)
	assert.Equal(t, first.FindingsTotal, res.FindingsTotal)
	assert.Equal(t, first.FindingsByKind, res.FindingsByKind)
}

func TestResumeRejectsDifferentWindowOrMode(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)

	cfg := ckConfig(kp, anchor, ns, newCK(t, path, true))
	cfg.ToTS = ckToTS + 1
	_, err := Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "same window")

	cfg = ckConfig(kp, anchor, ns, newCK(t, path, true))
	cfg.SkipContent = true
	_, err = Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "skip-content")

	cfg = ckConfig(kp, anchor, ns, newCK(t, path, true))
	cfg.Partitions = []int{0, 1}
	_, err = Scan(context.Background(), cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "partition set")
}

// A resumed scan carries finished partitions over with the verdict they were
// given, so the freshness bound must not change between segments: a looser one
// would keep an earlier run's stale-head, a stricter one would never re-judge a
// head the earlier run accepted. Only the EFFECTIVE bound matters.
func TestResumeRejectsADifferentHeadAgeBound(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns) // written with the default bound (MaxHeadAge zero = 24h)

	resume := func(maxHeadAge time.Duration) error {
		cfg := ckConfig(kp, anchor, ns, newCK(t, path, true))
		cfg.MaxHeadAge = maxHeadAge
		_, err := Scan(context.Background(), cfg)
		return err
	}

	t.Run("a stricter bound is refused", func(t *testing.T) {
		err := resume(time.Hour)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--max-head-age")
		assert.Contains(t, err.Error(), "24h0m0s")
		assert.Contains(t, err.Error(), "1h0m0s")
	})
	t.Run("a looser bound is refused too", func(t *testing.T) {
		require.Error(t, resume(7*24*time.Hour))
	})
	t.Run("disabling the check is a different bound", func(t *testing.T) {
		err := resume(NoHeadAgeLimit)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "0 (no limit)")
	})
	t.Run("the default spelled out is the same bound and resumes", func(t *testing.T) {
		require.NoError(t, resume(DefaultMaxHeadAge))
	})
}

// delayBoundedAnchor gives a fake anchor the optional AnchorDelayBound an immudb
// client has, so a test can vary the bound the checkpoint records.
type delayBoundedAnchor struct {
	AnchorClient
	bound time.Duration
}

func (d *delayBoundedAnchor) AnchorDelayBound() time.Duration { return d.bound }

func TestResumeRejectsADifferentAnchorDelayBound(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	_, err := Scan(context.Background(), ckConfig(kp,
		&delayBoundedAnchor{AnchorClient: &failingAnchor{fakeAnchorClient: anchor, at: "c-5"}, bound: 24 * time.Hour},
		ns, newCK(t, path, false)))
	require.Error(t, err)

	resume := func(a AnchorClient) error {
		_, err := Scan(context.Background(), ckConfig(kp, a, ns, newCK(t, path, true)))
		return err
	}

	err = resume(&delayBoundedAnchor{AnchorClient: anchor, bound: time.Hour})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--max-anchor-delay")
	assert.Contains(t, err.Error(), "24h0m0s")
	assert.Contains(t, err.Error(), "1h0m0s")

	err = resume(&delayBoundedAnchor{AnchorClient: anchor, bound: 0}) // no limit
	require.Error(t, err)
	assert.Contains(t, err.Error(), "0 (no limit)")

	err = resume(anchor) // an anchor that has no bound at all records 0
	require.Error(t, err, "a checkpoint written under a bound is not resumable against an anchor that has none")

	require.NoError(t, resume(&delayBoundedAnchor{AnchorClient: anchor, bound: 24 * time.Hour}))
}

func TestImmudbClientAnchorDelayBoundIsTheEffectiveBound(t *testing.T) {
	cases := []struct {
		name string
		set  time.Duration
		want time.Duration
	}{
		{"zero selects the default the verifier applies", 0, verify.DefaultMaxAnchorDelay},
		{"an explicit bound is used as is", 90 * time.Minute, 90 * time.Minute},
		{"a negative value (no limit) is recorded as 0", verify.NoAnchorDelayLimit, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &ImmudbClient{MaxAnchorDelay: tc.set}
			assert.Equal(t, tc.want, c.AnchorDelayBound())
		})
	}
	var _ anchorDelayBounded = (*ImmudbClient)(nil) // the scan finds the bound through this interface
}

func TestCheckpointRecordsTheEffectiveBounds(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	read := func(maxHeadAge time.Duration) checkpointFingerprint {
		path := filepath.Join(t.TempDir(), "scan.ckpt")
		cfg := ckConfig(kp, anchor, ns, newCK(t, path, false))
		cfg.MaxHeadAge = maxHeadAge
		_, err := Scan(context.Background(), cfg)
		require.NoError(t, err)
		return loadedFingerprint(t, path)
	}
	assert.Equal(t, int64(24*time.Hour/time.Millisecond), read(0).MaxHeadAgeMs, "the default is recorded as 24h, not 0")
	assert.Equal(t, int64(time.Hour/time.Millisecond), read(time.Hour).MaxHeadAgeMs)
	assert.Equal(t, int64(0), read(NoHeadAgeLimit).MaxHeadAgeMs, "disabled is recorded as 0")
}

func TestBoundText(t *testing.T) {
	assert.Equal(t, "0 (no limit)", boundText(0))
	assert.Equal(t, "1h0m0s", boundText(int64(time.Hour/time.Millisecond)))
	assert.Equal(t, "24h0m0s", boundText(int64(24*time.Hour/time.Millisecond)))
}

func TestCheckpointFileRules(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)

	_, err := NewCheckpoint(CheckpointOptions{Path: path})
	require.Error(t, err, "a fresh run must not overwrite a checkpoint")
	assert.Contains(t, err.Error(), "--resume")

	_, err = NewCheckpoint(CheckpointOptions{Path: filepath.Join(t.TempDir(), "missing"), Resume: true})
	require.Error(t, err)

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	edited := strings.Replace(string(data), "c-3", "c-9", 1)
	require.NotEqual(t, string(data), edited)
	bad := filepath.Join(t.TempDir(), "edited.ckpt")
	require.NoError(t, os.WriteFile(bad, []byte(edited), 0o600))
	_, err = NewCheckpoint(CheckpointOptions{Path: bad, Resume: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "integrity")

	trunc := filepath.Join(t.TempDir(), "trunc.ckpt")
	require.NoError(t, os.WriteFile(trunc, data[:len(data)/2], 0o600))
	_, err = NewCheckpoint(CheckpointOptions{Path: trunc, Resume: true})
	require.Error(t, err)

	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temp files left behind")
}

func TestCheckpointWindowIsReadableForResume(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns)
	from, to, ok := newCK(t, path, true).Window()
	require.True(t, ok)
	assert.Equal(t, int64(0), from)
	assert.Equal(t, int64(ckToTS), to)
	_, _, ok = (*Checkpoint)(nil).Window()
	assert.False(t, ok)
}

// A heartbeat between data roots must not let the checkpoint move past an
// unverified root, and a resume after one must continue correctly.
func TestResumeAcrossHeartbeatRoots(t *testing.T) {
	kp := genTestKeyPair(t)
	anchor := newFakeAnchorClient()
	ns := newFakeNotaryServer(t)
	var prevID string
	var prevHash []byte
	seq := int64(0)
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("h-%d", i)
		ts := int64(1000 * (i + 1))
		var root rootFixture
		if i%2 == 1 { // heartbeat re-asserting the predecessor's to_seq
			root = buildSignedRoot(t, kp, prevHash, 0, 1, 0, seq-1, seq-1, ts, prevID, prevHash)
		} else {
			b := buildBatch(t, kp, 0, 1, seq, 2, ts, prevID, prevHash)
			root = b.root
			ns.leaves[id] = b.leaves
			seq += 2
		}
		anchor.windows[0] = append(anchor.windows[0], rootAs(id, root))
		prevID = id
		prevHash = root.hash()
	}
	anchor.heads[0] = &AnchorPointer{RootID: "h-7", ToSeq: seq - 1, NotaryTsTo: 8000}

	full, err := Scan(context.Background(), ckConfig(kp, anchor, ns, nil))
	require.NoError(t, err)
	require.Equal(t, 0, full.ExitCode, "%+v", full.Findings)

	path := filepath.Join(t.TempDir(), "hb.ckpt")
	_, err = Scan(context.Background(), ckConfig(kp, &failingAnchor{fakeAnchorClient: anchor, at: "h-6"}, ns, newCK(t, path, false)))
	require.Error(t, err)
	pc, ok := newCK(t, path, true).prior(0)
	require.True(t, ok)
	require.NotNil(t, pc.Boundary)
	assert.NotContains(t, []string{"h-5", "h-6", "h-7"}, pc.Boundary.RootID, "the frontier must not pass the unverified roots")

	res, err := Scan(context.Background(), ckConfig(kp, anchor, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode, "%+v", res.Findings)
	assert.Equal(t, full.RootsWalked, res.RootsWalked)
	assert.Equal(t, full.LeavesCensused, res.LeavesCensused)
}

func TestCheckpointIntervalThrottlesWrites(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	now := time.Unix(1_000, 0)
	ck, err := NewCheckpoint(CheckpointOptions{Path: path, Interval: time.Minute, Now: func() time.Time { return now }})
	require.NoError(t, err)
	var writes int
	anchor2 := &writeCountingAnchor{fakeAnchorClient: anchor, onProof: func() {
		if st, err := os.Stat(path); err == nil {
			_ = st
			writes++
		}
	}}
	_, err = Scan(context.Background(), ckConfig(kp, anchor2, ns, ck))
	require.NoError(t, err)
	assert.Positive(t, writes)
	// The clock never advanced, so only the first root's state and the forced
	// end-of-partition write could have changed the file: it ends complete.
	pc, ok := newCK(t, path, true).prior(0)
	require.True(t, ok)
	assert.True(t, pc.Done)
}

type writeCountingAnchor struct {
	*fakeAnchorClient
	onProof func()
}

func (w *writeCountingAnchor) VerifyAnchorProof(ctx context.Context, r EnumeratedRoot, k interface{}) (AnchorProofResult, error) {
	w.onProof()
	return w.fakeAnchorClient.VerifyAnchorProof(ctx, r, k)
}

// markerFailingAnchor is a failingAnchor that also reports a delete marker and
// a note, as the S3 anchor does when the bucket holds one.
type markerFailingAnchor struct {
	*failingAnchor
}

func (markerFailingAnchor) DeleteMarkersInWindow(context.Context, int, int64, int64) ([]string, string, error) {
	return []string{"roots/0/x"}, "delete-marker note", nil
}

// TestResumeDoesNotDoubleCountDeleteMarker pins that the delete-marker check,
// which re-runs on every pass over a partition, is not also carried in the
// checkpoint: a resumed scan reports it once.
func TestResumeDoesNotDoubleCountDeleteMarker(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	failing := markerFailingAnchor{&failingAnchor{fakeAnchorClient: anchor, at: "c-5"}}
	_, err := Scan(context.Background(), ckConfig(kp, failing, ns, newCK(t, path, false)))
	require.Error(t, err)

	res, err := Scan(context.Background(), ckConfig(kp, &markerAnchor{fakeAnchorClient: anchor, keys: []string{"roots/0/x"}, note: "delete-marker note"}, ns, newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, 1, res.FindingsTotal)
	assert.Equal(t, 1, res.FindingsByKind["anchor-delete-marker"])
	n := 0
	for _, note := range res.Notes {
		if strings.Contains(note, "delete-marker note") {
			n++
		}
	}
	assert.Equal(t, 1, n, "the note is reported once, not carried and re-added")
}

// WriteErr reports a failed checkpoint write, so a caller never claims the
// file was saved when it was not.
func TestCheckpointWriteErrReportsFailedWrite(t *testing.T) {
	var nilCk *Checkpoint
	require.NoError(t, nilCk.WriteErr())

	dir := t.TempDir()
	ck, err := NewCheckpoint(CheckpointOptions{Path: filepath.Join(dir, "scan.ckpt")})
	require.NoError(t, err)
	require.NoError(t, ck.begin(checkpointFingerprint{FromTS: 0, ToTS: 10, AnchorTier: "s3", Target: "t"}))
	require.NoError(t, ck.WriteErr())

	require.NoError(t, os.RemoveAll(dir)) // the write below cannot create its temp file
	err = ck.finish(false)
	require.Error(t, err)
	assert.Error(t, ck.WriteErr())
	assert.Contains(t, ck.WriteErr().Error(), "writing checkpoint")
}

// A file that appears at the checkpoint path after it was opened (for example a
// findings file another output created there) must not be replaced by the
// checkpoint's atomic rename: that would silently discard the other output.
func TestCheckpointBeginRefusesFileThatAppearedSinceOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	ck, err := NewCheckpoint(CheckpointOptions{Path: path})
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(path, []byte("findings\n"), 0o600)) // created by something else
	err = ck.begin(checkpointFingerprint{FromTS: 0, ToTS: 10, AnchorTier: "s3", Target: "t"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--checkpoint")
	assert.Contains(t, err.Error(), "appeared")

	got, rerr := os.ReadFile(path)
	require.NoError(t, rerr)
	assert.Equal(t, "findings\n", string(got), "the other output is left intact")
}

// The normal fresh run (nothing at the path) and a resume (the file is the
// checkpoint) are unaffected.
func TestCheckpointBeginFreshAndResumeStillWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	fp := checkpointFingerprint{FromTS: 0, ToTS: 10, AnchorTier: "s3", Target: "t"}

	ck, err := NewCheckpoint(CheckpointOptions{Path: path})
	require.NoError(t, err)
	require.NoError(t, ck.begin(fp))
	require.NoError(t, ck.finish(false))

	resumed, err := NewCheckpoint(CheckpointOptions{Path: path, Resume: true})
	require.NoError(t, err)
	require.NoError(t, resumed.begin(fp))
}

// Scan surfaces the guard: a scan whose checkpoint path was taken by another
// output stops before doing any work, and leaves that output intact.
func TestScanRefusesCheckpointPathTakenByAnotherOutput(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	ck, err := NewCheckpoint(CheckpointOptions{Path: path})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("{\"finding\":1}\n"), 0o600))

	_, err = Scan(context.Background(), ckConfig(kp, anchor, ns, ck))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "appeared after it was opened")

	got, rerr := os.ReadFile(path)
	require.NoError(t, rerr)
	assert.Equal(t, "{\"finding\":1}\n", string(got))
}

// A partition whose head pointer is unusable and that has no in-window roots is
// reported once, as an anchor-head finding; step 6 deliberately does not also
// call it a whole-partition drop. Resuming a completed checkpoint must give the
// same verdict as the uninterrupted run, not add the finding the first run
// suppressed (or a misleading "never anchored" note).
func TestResumeKeepsMalformedHeadSuppressionForDonePartition(t *testing.T) {
	kp, anchor, ns := setupTwoPartitions(t) // partition 1 has no roots; partition 0 attests a larger count
	anchor.headErr[1] = malformedHead(1)
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	cfg := func(ck *Checkpoint) Config {
		return Config{
			Partitions: []int{0, 1}, FromTS: 0, ToTS: 10000,
			Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring, Checkpoint: ck,
		}
	}

	first, err := Scan(context.Background(), cfg(newCK(t, path, false)))
	require.NoError(t, err)
	require.Equal(t, map[string]int{"anchor-head": 1}, first.FindingsByKind)

	resumed, err := Scan(context.Background(), cfg(newCK(t, path, true)))
	require.NoError(t, err)
	assert.Equal(t, first.ExitCode, resumed.ExitCode)
	assert.Equal(t, first.FindingsTotal, resumed.FindingsTotal, "a resumed run must not raise findings the original suppressed")
	assert.Equal(t, first.FindingsByKind, resumed.FindingsByKind)
	for _, n := range resumed.Notes {
		assert.NotContains(t, n, "never anchored", "a malformed pointer is not an unanchored partition")
	}
}

// The flag is saved with a finished partition and restored with it.
func TestCheckpointHeadMalformedRoundTrips(t *testing.T) {
	ps := &partitionScan{partition: 1, col: newFindingCollector(nil, 0), headMalformed: true}
	pc := ps.checkpointState(true)
	assert.True(t, pc.HeadMalformed)

	restored := &partitionScan{partition: 1, col: newFindingCollector(nil, 0)}
	restored.restore(pc)
	assert.True(t, restored.headMalformed)
}

// The hash algorithm is saved with a partition, whether finished or not, and
// restored with it, so a resumed run still compares algorithms across partitions.
func TestCheckpointHashAlgRoundTrips(t *testing.T) {
	for _, done := range []bool{true, false} {
		ps := &partitionScan{partition: 1, col: newFindingCollector(nil, 0), hashAlg: notaryv1.HashAlgorithm_SHA_256}
		ps.front = &frontier{}
		pc := ps.checkpointState(done)
		assert.Equal(t, "SHA_256", pc.HashAlg, "done=%v", done)

		restored := &partitionScan{partition: 1, col: newFindingCollector(nil, 0)}
		restored.restore(pc)
		assert.Equal(t, notaryv1.HashAlgorithm_SHA_256, restored.hashAlg, "done=%v", done)
	}

	// A partition with no verified root records nothing, and restores to unspecified.
	none := &partitionScan{partition: 2, col: newFindingCollector(nil, 0)}
	pc := none.checkpointState(true)
	assert.Empty(t, pc.HashAlg)
	restored := &partitionScan{partition: 2, col: newFindingCollector(nil, 0)}
	restored.restore(pc)
	assert.Equal(t, notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED, restored.hashAlg)
}

// reorderAnchor makes a resumed enumeration (fromTS > 0) start with the
// window's first root, whose notary_ts_to is before the resume boundary: an
// ordering finding on the first root the resumed run reads. It also fails
// VerifyAnchorProof at one root, to interrupt the run.
type reorderAnchor struct {
	*failingAnchor
}

func (a *reorderAnchor) EnumerateRootsInWindow(ctx context.Context, p int, from, to int64) (RootIterator, error) {
	it, err := a.failingAnchor.EnumerateRootsInWindow(ctx, p, from, to)
	if err != nil || from == 0 {
		return it, err
	}
	rest, err := CollectRoots(ctx, it)
	if err != nil {
		return nil, err
	}
	return SliceRoots(append([]EnumeratedRoot{a.windows[p][0]}, rest...)), nil
}

// An ordering finding on the first root a resumed run reads belongs to that
// run: saved at the base level it would be carried into the checkpoint and
// counted again by every later resume.
func TestResumeOrderingFindingOnFirstRootIsNotCarriedAcrossResumes(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	path := interrupt(t, kp, anchor, ns) // boundary c-3

	run := func(failAt string) (Result, error) {
		a := &reorderAnchor{&failingAnchor{fakeAnchorClient: anchor, at: failAt}}
		return Scan(context.Background(), ckConfig(kp, a, ns, newCK(t, path, true)))
	}
	ordering := func(r Result) int {
		n := 0
		for _, f := range r.Findings {
			if f.Kind == KindChain && strings.Contains(f.Detail, "out of order") {
				n++
			}
		}
		return n
	}

	// Two more resumes interrupted at the same root (so the boundary stays at
	// c-3), each raising the ordering finding once.
	for _, failAt := range []string{"c-5", "c-5"} {
		res, err := run(failAt)
		require.Error(t, err)
		assert.Equal(t, 1, res.FindingsTotal, "resume failing at %s: only this run's own finding", failAt)
		assert.Equal(t, 1, ordering(res))
	}
	// And a resume that completes.
	res, err := run("never")
	require.NoError(t, err)
	assert.Equal(t, 1, res.FindingsTotal, "the count must not grow with every resume: %+v", res.Findings)
	assert.Equal(t, 1, ordering(res))
}

// syncSink is a DurableFindingSink that records how many times it was synced
// and can fail its Sync.
type syncSink struct {
	syncs   atomic.Int64
	syncErr error
}

func (s *syncSink) WriteFinding(Finding) error { return nil }
func (s *syncSink) Reset() error               { return nil }
func (s *syncSink) Sync() error {
	s.syncs.Add(1)
	return s.syncErr
}

// A checkpoint is written only after the findings written so far are durable,
// so it never records progress past a finding that a crash could lose.
func TestCheckpointSyncsFindingsBeforeEachWrite(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	sink := &syncSink{}
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	cfg := ckConfig(kp, anchor, ns, newCK(t, path, false))
	cfg.FindingSink = sink
	_, err := Scan(context.Background(), cfg)
	require.NoError(t, err)
	assert.Positive(t, sink.syncs.Load(), "the sink is synced before the checkpoint is written")
}

// A sink that cannot be made durable stops the checkpoint from being written
// rather than letting it move past findings that may not be on disk.
func TestCheckpointNotWrittenWhenFindingsCannotBeSynced(t *testing.T) {
	kp, anchor, ns := buildCheckpointChain(t)
	sink := &syncSink{syncErr: errors.New("disk full")}
	path := filepath.Join(t.TempDir(), "scan.ckpt")
	cfg := ckConfig(kp, anchor, ns, newCK(t, path, false))
	cfg.FindingSink = sink
	_, _ = Scan(context.Background(), cfg)
	_, statErr := os.Stat(path)
	assert.True(t, os.IsNotExist(statErr), "no checkpoint file is written when the sink cannot be synced")
}
