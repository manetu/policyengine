//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// CheckpointVersion is the checkpoint file format version.
const CheckpointVersion = 1

// DefaultCheckpointInterval is how often a checkpoint is written when
// CheckpointOptions.Interval is unset.
const DefaultCheckpointInterval = 30 * time.Second

// maxCheckpointBytes bounds how much of a checkpoint file is read.
const maxCheckpointBytes = 512 << 20

// Boundary names the last root of a partition that has been FULLY verified:
// its checks (signature, chain link, anchor proof, contiguity) passed or were
// reported, and so were its batch density and every record of its leaves. A
// resumed scan continues after it.
type Boundary struct {
	RootID      string `json:"root_id"`
	RootHashB64 string `json:"root_hash_b64"`
	// ToSeq is the root's signed to_seq verbatim, so a never-sealed heartbeat
	// (2^64-1) and any unrepresentable value are recorded exactly, not coerced.
	ToSeq      uint64 `json:"to_seq"`
	NotaryTsTo int64  `json:"notary_ts_to"`
}

// Segment is one run of a (possibly resumed) scan.
type Segment struct {
	Run         int    `json:"run"`
	StartedMs   int64  `json:"started_ms"`
	EndedMs     int64  `json:"ended_ms,omitempty"`
	Outcome     string `json:"outcome"` // SegmentComplete, SegmentInterrupted or SegmentInProgress
	FindingsOut string `json:"findings_out,omitempty"`
}

// Segment outcomes. A segment still "in-progress" when a checkpoint is loaded
// never reached its final write (killed): it is reported as interrupted.
const (
	SegmentComplete    = "complete"
	SegmentInterrupted = "interrupted"
	SegmentInProgress  = "in-progress"
)

// PartitionCheckpoint is one partition's resumable state.
type PartitionCheckpoint struct {
	Partition int `json:"partition"`
	// Boundary is the last fully verified root; nil when none yet.
	Boundary *Boundary `json:"boundary,omitempty"`
	// Done is set once the partition's scan finished, including its head,
	// trailing-edge and tail checks. A resumed scan then reuses it as is.
	Done bool `json:"done,omitempty"`

	// Counters as of Boundary (or of the end, when Done).
	RootsWalked            int   `json:"roots_walked"`
	LeavesCensused         int   `json:"leaves_censused"`
	NonLeafOffsets         int64 `json:"non_leaf_offsets"`
	RecordsContentVerified int   `json:"records_content_verified"`
	MaxPartitionCount      int64 `json:"max_partition_count"`

	// HashAlg is the hash algorithm of the first verified root (an enum name),
	// kept so a resumed run still checks that partitions do not mix algorithms.
	HashAlg string `json:"hash_alg,omitempty"`

	// Findings raised up to Boundary (or all of them, when Done). A resumed
	// scan adds them to its totals, so a tamper found in an earlier run still
	// fails the resumed one. Their details are in that run's findings file.
	FindingsTotal  int            `json:"findings_total"`
	FindingsByKind map[string]int `json:"findings_by_kind,omitempty"`

	Notes []string `json:"notes,omitempty"`

	// The remainder is only set when Done.
	HeadOutsideWindow bool            `json:"head_outside_window,omitempty"`
	TailFinding       bool            `json:"tail_finding,omitempty"`
	EnumerationFailed bool            `json:"enumeration_failed,omitempty"`
	HeadMalformed     bool            `json:"head_malformed,omitempty"`
	Head              *checkpointHead `json:"head,omitempty"`
}

type checkpointHead struct {
	RootID     string `json:"root_id"`
	ToSeq      int64  `json:"to_seq"`
	NotaryTsTo int64  `json:"notary_ts_to"`
	HeadTs     int64  `json:"head_ts"`
}

// checkpointFingerprint is what a resumed scan must have in common with the
// run that wrote the checkpoint: the checkpoint says "these roots, of this
// window, were verified this way".
//
// "This way" includes the verdict thresholds. A partition carried over as Done
// keeps the verdict it was given, and a partially scanned one keeps the roots it
// already verified, so a resume that quietly used a different bound would mix
// verdicts judged against two different standards: a looser --max-head-age
// would keep an earlier run's stale-head finding, a stricter one would never
// re-judge a head the earlier run accepted. Both bounds are stored as the
// EFFECTIVE value in milliseconds (0 = no limit), so an explicit default equals
// the default, and "disabled" differs from both.
//
// Deliberately NOT here: --trusted-now. It defaults to the current time, so every
// resume has a different one; each segment is judged at its own clock, as two
// separate scans would be.
type checkpointFingerprint struct {
	FromTS           int64  `json:"from_ts"`
	ToTS             int64  `json:"to_ts"`
	AnchorTier       string `json:"anchor_tier"`
	Target           string `json:"target,omitempty"`
	SkipContent      bool   `json:"skip_content"`
	AllPartitions    bool   `json:"all_partitions"`
	Partitions       []int  `json:"partitions,omitempty"`
	MaxHeadAgeMs     int64  `json:"max_head_age_ms"`
	MaxAnchorDelayMs int64  `json:"max_anchor_delay_ms"`
}

type checkpointBody struct {
	Version     int                   `json:"version"`
	Fingerprint checkpointFingerprint `json:"fingerprint"`
	Segments    []Segment             `json:"segments"`
	Partitions  []PartitionCheckpoint `json:"partitions"`
}

// checkpointFile wraps the body with its SHA-256, so a truncated or corrupted
// file is refused rather than resumed from. The digest is unkeyed: it detects
// accidental damage only. Anyone who can write the file can recompute it, so a
// checkpoint is local state of the verifier, never evidence the anchor vouches
// for, and the file should be protected like the findings it summarises (the CLI
// reference for `audit completeness` says the same).
type checkpointFile struct {
	Body   json.RawMessage `json:"body"`
	SHA256 string          `json:"sha256"`
}

// CheckpointOptions configures NewCheckpoint.
type CheckpointOptions struct {
	Path string
	// Resume loads the existing file. Without it an existing file is an error:
	// a checkpoint is evidence of earlier verification, not something a fresh
	// run silently replaces.
	Resume bool
	// Interval is the minimum time between checkpoint writes
	// (DefaultCheckpointInterval when <= 0).
	Interval time.Duration
	// FindingsOut is recorded in this run's segment: where its findings stream
	// went, so the report can point at it.
	FindingsOut string
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

// Checkpoint records a scan's progress so an interrupted scan can resume. It
// is safe for concurrent use by the scan's partition goroutines.
type Checkpoint struct {
	opts CheckpointOptions

	mu         sync.Mutex
	fp         checkpointFingerprint
	hasFP      bool
	loaded     map[int]PartitionCheckpoint // state from the file being resumed
	live       map[int]PartitionCheckpoint // loaded, overlaid by this run's progress
	priorSegs  []Segment
	seg        Segment
	lastWrite  time.Time
	lastRecord map[int]time.Time
	dirty      bool
	loadedFP   *checkpointFingerprint
	frozen     bool  // no further progress is recorded (a finding could not be saved)
	writeErr   error // outcome of the most recent attempt to write the file
	// syncFindings, when set, makes the findings written so far durable before
	// the file is written (see DurableFindingSink).
	syncFindings func() error
}

// freeze stops the checkpoint recording further progress, so it never moves
// past a finding that was not persisted. finish still writes the file.
func (c *Checkpoint) freeze() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.frozen = true
	c.mu.Unlock()
}

// NewCheckpoint opens a checkpoint at opts.Path. With opts.Resume the file is
// loaded and verified; otherwise the path must not exist.
func NewCheckpoint(opts CheckpointOptions) (*Checkpoint, error) {
	if opts.Path == "" {
		return nil, errors.New("scan: checkpoint path is empty")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultCheckpointInterval
	}
	c := &Checkpoint{opts: opts, loaded: map[int]PartitionCheckpoint{}, live: map[int]PartitionCheckpoint{}, lastRecord: map[int]time.Time{}}
	if opts.Resume {
		body, err := readCheckpoint(opts.Path)
		if err != nil {
			return nil, err
		}
		c.loadedFP = &body.Fingerprint
		for _, s := range body.Segments {
			if s.Outcome != SegmentComplete {
				s.Outcome = SegmentInterrupted
			}
			c.priorSegs = append(c.priorSegs, s)
		}
		for _, p := range body.Partitions {
			c.loaded[p.Partition] = p
		}
		c.resetLiveLocked()
		return c, nil
	}
	if _, err := os.Stat(opts.Path); err == nil {
		return nil, fmt.Errorf("--checkpoint %s already exists; refusing to overwrite it (pass --resume to continue from it, or move it)", opts.Path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("--checkpoint: %w", err)
	}
	return c, nil
}

// Window returns the window of the checkpoint being resumed.
func (c *Checkpoint) Window() (fromTS, toTS int64, ok bool) {
	if c == nil || c.loadedFP == nil {
		return 0, 0, false
	}
	return c.loadedFP.FromTS, c.loadedFP.ToTS, true
}

// Resumed reports whether this checkpoint was loaded from an earlier run.
func (c *Checkpoint) Resumed() bool { return c != nil && c.loadedFP != nil }

// Path is the checkpoint file.
func (c *Checkpoint) Path() string {
	if c == nil {
		return ""
	}
	return c.opts.Path
}

func readCheckpoint(path string) (*checkpointBody, error) {
	f, err := os.Open(path) // #nosec G304 -- CLI intentionally reads the user-provided path
	if err != nil {
		return nil, fmt.Errorf("--resume: cannot read checkpoint: %w", err)
	}
	defer func() { _ = f.Close() }()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(f, maxCheckpointBytes+1)); err != nil {
		return nil, fmt.Errorf("--resume: cannot read checkpoint %s: %w", path, err)
	}
	if buf.Len() > maxCheckpointBytes {
		return nil, fmt.Errorf("--resume: checkpoint %s exceeds %d bytes", path, maxCheckpointBytes)
	}
	var file checkpointFile
	if err := json.Unmarshal(buf.Bytes(), &file); err != nil {
		return nil, fmt.Errorf("--resume: checkpoint %s is not valid: %w", path, err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, file.Body); err != nil {
		return nil, fmt.Errorf("--resume: checkpoint %s is not valid: %w", path, err)
	}
	sum := sha256.Sum256(compact.Bytes())
	if hex.EncodeToString(sum[:]) != file.SHA256 {
		return nil, fmt.Errorf("--resume: checkpoint %s fails its integrity check (truncated or edited); refusing to resume from it", path)
	}
	var body checkpointBody
	if err := json.Unmarshal(compact.Bytes(), &body); err != nil {
		return nil, fmt.Errorf("--resume: checkpoint %s is not valid: %w", path, err)
	}
	if body.Version != CheckpointVersion {
		return nil, fmt.Errorf("--resume: checkpoint %s has format version %d; this build reads version %d", path, body.Version, CheckpointVersion)
	}
	return &body, nil
}

func (c *Checkpoint) resetLiveLocked() {
	c.live = make(map[int]PartitionCheckpoint, len(c.loaded))
	for k, v := range c.loaded {
		c.live[k] = v
	}
}

// begin binds the checkpoint to this scan. A resumed checkpoint must describe
// the same window, anchor tier, content mode and partition set.
func (c *Checkpoint) begin(fp checkpointFingerprint) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loadedFP != nil {
		if err := compareFingerprints(*c.loadedFP, fp); err != nil {
			return fmt.Errorf("scan: --resume: %w", err)
		}
	} else if !c.hasFP {
		// A fresh checkpoint was opened when nothing was at its path. Its first
		// write is an atomic rename, which would silently replace whatever has
		// appeared there since -- typically another output (--findings-out,
		// --output) created at the same path under a spelling the up-front
		// comparison could not see, such as a case-insensitive name or a
		// hard link. Refuse rather than discard it.
		if _, err := os.Stat(c.opts.Path); err == nil {
			return fmt.Errorf("scan: --checkpoint %s appeared after it was opened (another output, such as --findings-out or --output, may name the same file); refusing to replace it", c.opts.Path)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("--checkpoint: %w", err)
		}
	}
	c.fp, c.hasFP = fp, true
	c.seg = Segment{Run: len(c.priorSegs) + 1, StartedMs: c.opts.Now().UnixMilli(), Outcome: SegmentInProgress, FindingsOut: c.opts.FindingsOut}
	c.dirty = true
	return c.writeLocked()
}

func compareFingerprints(old, cur checkpointFingerprint) error {
	switch {
	case old.FromTS != cur.FromTS || old.ToTS != cur.ToTS:
		return fmt.Errorf("the checkpoint covers window [%d, %d) ms but this run asks for [%d, %d): a resumed scan must use the same window (omit --from-ts/--last/--to-ts to take it from the checkpoint)", old.FromTS, old.ToTS, cur.FromTS, cur.ToTS)
	case old.AnchorTier != cur.AnchorTier:
		return fmt.Errorf("the checkpoint was written against anchor tier %q but this run uses %q", old.AnchorTier, cur.AnchorTier)
	case old.Target != cur.Target:
		return errors.New("the checkpoint was written against a different target (anchor endpoint/bucket/database, notary URL or pinned keys): refusing to resume it against this one")
	case old.SkipContent != cur.SkipContent:
		return fmt.Errorf("the checkpoint was written with skip-content=%t but this run has it %t: content verification must not change between segments", old.SkipContent, cur.SkipContent)
	case old.AllPartitions != cur.AllPartitions || !equalInts(old.Partitions, cur.Partitions):
		return errors.New("the checkpoint was written for a different partition set; resume with the same --partitions")
	case old.MaxHeadAgeMs != cur.MaxHeadAgeMs:
		return fmt.Errorf("the checkpoint was written with --max-head-age %s but this run has %s: the head freshness bound must not change between segments, because a partition carried over from the checkpoint keeps the stale-head verdict it was given under the old one (resume with the same --max-head-age, or start a new scan)", boundText(old.MaxHeadAgeMs), boundText(cur.MaxHeadAgeMs))
	case old.MaxAnchorDelayMs != cur.MaxAnchorDelayMs:
		return fmt.Errorf("the checkpoint was written with --max-anchor-delay %s but this run has %s: the anchor delay bound must not change between segments, because roots already verified were judged against the old one (resume with the same --max-anchor-delay, or start a new scan)", boundText(old.MaxAnchorDelayMs), boundText(cur.MaxAnchorDelayMs))
	}
	return nil
}

// boundText renders a stored bound (milliseconds, 0 = no limit) for a message.
func boundText(ms int64) string {
	if ms == 0 {
		return "0 (no limit)"
	}
	return (time.Duration(ms) * time.Millisecond).String()
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// prior returns the state loaded for partition, if resuming and it has any.
func (c *Checkpoint) prior(partition int) (PartitionCheckpoint, bool) {
	if c == nil {
		return PartitionCheckpoint{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.loaded[partition]
	return p, ok
}

// reset discards this run's progress ahead of the all-partitions re-run over a
// wider set, mirroring the findings reset. State loaded from the file stays.
func (c *Checkpoint) reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resetLiveLocked()
	c.lastRecord = map[int]time.Time{}
	c.dirty = true
}

// due reports whether the partition's state is worth building and recording
// now (checkpointing is on and the interval has elapsed).
func (c *Checkpoint) due(partition int) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opts.Now().Sub(c.lastRecord[partition]) >= c.opts.Interval
}

// record stores a partition's state and writes the file when the interval has
// elapsed. force stores and writes regardless (partition end, error exit).
func (c *Checkpoint) record(pc PartitionCheckpoint, force bool) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.frozen {
		return nil
	}
	now := c.opts.Now()
	if !force && now.Sub(c.lastRecord[pc.Partition]) < c.opts.Interval {
		return nil
	}
	c.lastRecord[pc.Partition] = now
	c.live[pc.Partition] = pc
	c.dirty = true
	if force || now.Sub(c.lastWrite) >= c.opts.Interval {
		return c.writeLocked()
	}
	return nil
}

// finish writes the final state, marking this run's segment complete or
// interrupted.
func (c *Checkpoint) finish(complete bool) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seg.EndedMs = c.opts.Now().UnixMilli()
	c.seg.Outcome = SegmentInterrupted
	if complete {
		c.seg.Outcome = SegmentComplete
	}
	c.dirty = true
	return c.writeLocked()
}

// WriteErr is the error from the most recent attempt to write the checkpoint
// file, or nil if that write succeeded (or none was needed yet). It lets a
// caller avoid claiming a checkpoint was saved when the last write failed.
func (c *Checkpoint) WriteErr() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeErr
}

// segments returns every run so far, this one last.
func (c *Checkpoint) segments() []Segment {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]Segment(nil), c.priorSegs...)
	return append(out, c.seg)
}

func (c *Checkpoint) writeLocked() (err error) {
	if !c.hasFP || !c.dirty {
		return nil
	}
	defer func() { c.writeErr = err }()
	if c.syncFindings != nil {
		if err := c.syncFindings(); err != nil {
			return fmt.Errorf("scan: making findings durable before the checkpoint: %w", err)
		}
	}
	body := checkpointBody{Version: CheckpointVersion, Fingerprint: c.fp}
	body.Segments = append(append(body.Segments, c.priorSegs...), c.seg)
	for _, p := range c.live {
		body.Partitions = append(body.Partitions, p)
	}
	sort.Slice(body.Partitions, func(i, j int) bool { return body.Partitions[i].Partition < body.Partitions[j].Partition })
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("scan: encoding checkpoint: %w", err)
	}
	sum := sha256.Sum256(raw)
	data, err := json.Marshal(checkpointFile{Body: raw, SHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		return fmt.Errorf("scan: encoding checkpoint: %w", err)
	}
	if err := writeFileAtomic(c.opts.Path, append(data, '\n')); err != nil {
		return fmt.Errorf("scan: writing checkpoint %s: %w", c.opts.Path, err)
	}
	c.lastWrite, c.dirty = c.opts.Now(), false
	return nil
}

// writeFileAtomic replaces path via a synced temp file and a rename, so a kill
// mid-write leaves the previous checkpoint intact.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	// os.CreateTemp creates the file 0600, so it is never readable by others.
	if err := os.Rename(name, path); err != nil {
		cleanup()
		return err
	}
	// Make the rename itself durable. Not every platform can fsync a directory,
	// and the data is already on disk, so a failure here is not an error.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// ---- per-partition bookkeeping ----

// tally counts findings by kind.
type tally struct {
	total  int
	byKind map[string]int
}

func (t *tally) inc(kind string) {
	t.total++
	if t.byKind == nil {
		t.byKind = map[string]int{}
	}
	t.byKind[kind]++
}

func (t tally) clone() tally {
	out := tally{total: t.total}
	if len(t.byKind) > 0 {
		out.byKind = make(map[string]int, len(t.byKind))
		for k, v := range t.byKind {
			out.byKind[k] = v
		}
	}
	return out
}

func (t *tally) merge(o tally) {
	for k, v := range o.byKind {
		if t.byKind == nil {
			t.byKind = map[string]int{}
		}
		t.byKind[k] += v
	}
	t.total += o.total
}

// Finding levels: which part of the partition's pass raised a finding. The
// pass is pipelined (roots are checked ahead of their records), so the
// findings that belong to a verified boundary are the base ones, the
// root-level ones as of that root, and the leaf-level ones so far.
const (
	lvlHead = iota // head cross-check: re-run on resume, so never carried over
	lvlBase        // before the first root (leading edge) and carried-over findings
	lvlRoot        // per-root checks (steps 2-4), snapshotted per root
	lvlLeaf        // per-root records (steps 7-8), in verification order
	lvlEnd         // trailing edge and tail
	numLevels
)

// frontier is a partition's state as of its last fully verified root.
type frontier struct {
	boundary    Boundary
	rootsWalked int
	nonLeaf     int64
	maxPartCnt  int64
	notesLen    int
	rootTally   tally
	// leaf-level counters, filled in when the root's records are verified
	leaves    int
	content   int
	leafTally tally
}

// snapshotRoot captures the root-level state after root's checks.
func (ps *partitionScan) snapshotRoot(root EnumeratedRoot) frontier {
	b := Boundary{RootID: root.RootID}
	b.RootHashB64 = auditcore.B64URLEncode(root.Root.GetRootHash())
	b.ToSeq = root.Root.GetToSeq()
	b.NotaryTsTo = root.Root.GetNotaryTsTo()
	return frontier{
		boundary: b, rootsWalked: ps.rootsWalked, nonLeaf: ps.nonLeafOffsets,
		maxPartCnt: ps.maxPartCount, notesLen: len(ps.notes), rootTally: ps.tallies[lvlRoot].clone(),
	}
}

// reached marks f's root fully verified: the partition's leaf-level state now
// belongs to it.
func (ps *partitionScan) reached(f frontier) error {
	f.leaves = ps.leavesCensused
	f.content = ps.recordsContentVerified
	f.leafTally = ps.tallies[lvlLeaf].clone()
	ps.front = &f
	if !ps.ck.due(ps.partition) {
		return nil
	}
	return ps.ck.record(ps.checkpointState(false), false)
}

// checkpointState builds the partition's checkpoint entry: its last fully
// verified root, or, when done, its whole outcome.
func (ps *partitionScan) checkpointState(done bool) PartitionCheckpoint {
	pc := PartitionCheckpoint{Partition: ps.partition, Done: done}
	if ps.hashAlg != notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
		pc.HashAlg = ps.hashAlg.String()
	}
	var t tally
	if done {
		for i := range ps.tallies {
			t.merge(ps.tallies[i])
		}
		pc.RootsWalked, pc.LeavesCensused = ps.rootsWalked, ps.leavesCensused
		pc.NonLeafOffsets, pc.RecordsContentVerified, pc.MaxPartitionCount = ps.nonLeafOffsets, ps.recordsContentVerified, ps.maxPartCount
		pc.Notes = append([]string(nil), ps.notes...)
		pc.HeadOutsideWindow, pc.TailFinding, pc.EnumerationFailed = ps.headOutsideWindow, ps.tailFinding, ps.enumerationFailed
		pc.HeadMalformed = ps.headMalformed
		if ps.head != nil {
			pc.Head = &checkpointHead{RootID: ps.head.RootID, ToSeq: ps.head.ToSeq, NotaryTsTo: ps.head.NotaryTsTo, HeadTs: ps.head.HeadTs}
		}
		if ps.front != nil {
			b := ps.front.boundary
			pc.Boundary = &b
		}
	} else if f := ps.front; f != nil {
		b := f.boundary
		pc.Boundary = &b
		t.merge(ps.tallies[lvlBase])
		t.merge(f.rootTally)
		t.merge(f.leafTally)
		pc.RootsWalked, pc.LeavesCensused, pc.NonLeafOffsets = f.rootsWalked, f.leaves, f.nonLeaf
		pc.RecordsContentVerified, pc.MaxPartitionCount = f.content, f.maxPartCnt
		pc.Notes = append([]string(nil), ps.notes[:f.notesLen]...)
	}
	pc.FindingsTotal, pc.FindingsByKind = t.total, t.byKind
	return pc
}

// flushCheckpoint force-writes the partition's current state; the partition
// calls it on every exit so an interrupted scan keeps all verified progress.
func (ps *partitionScan) flushCheckpoint(done bool) error {
	if ps.ck == nil || (!done && ps.front == nil) {
		return nil
	}
	return ps.ck.record(ps.checkpointState(done), true)
}

// restore seeds ps from pc, the state of an earlier run.
func (ps *partitionScan) restore(pc PartitionCheckpoint) {
	ps.rootsWalked, ps.leavesCensused, ps.nonLeafOffsets = pc.RootsWalked, pc.LeavesCensused, pc.NonLeafOffsets
	ps.recordsContentVerified, ps.maxPartCount = pc.RecordsContentVerified, pc.MaxPartitionCount
	ps.notes = append([]string(nil), pc.Notes...)
	if v, ok := notaryv1.HashAlgorithm_value[pc.HashAlg]; ok {
		ps.hashAlg = notaryv1.HashAlgorithm(v)
	}
	prior := tally{total: pc.FindingsTotal, byKind: pc.FindingsByKind}
	ps.tallies[lvlBase].merge(prior)
	ps.nfindings += pc.FindingsTotal
	ps.col.addPrior(prior)
	ps.progress.restored(ps.partition, pc)
	if pc.Boundary != nil {
		b := *pc.Boundary
		ps.resumedFrom = &b
		f := frontier{
			boundary: b, rootsWalked: pc.RootsWalked, nonLeaf: pc.NonLeafOffsets, maxPartCnt: pc.MaxPartitionCount,
			notesLen: len(ps.notes), leaves: pc.LeavesCensused, content: pc.RecordsContentVerified,
		}
		ps.front = &f
	}
	if pc.Done {
		ps.restored = true
		ps.headOutsideWindow, ps.tailFinding, ps.enumerationFailed = pc.HeadOutsideWindow, pc.TailFinding, pc.EnumerationFailed
		// Step 6 skips a partition whose unusable head was already reported as
		// an anchor-head finding; without this a resumed run would describe the
		// same pointer as absent and add the finding the original suppressed.
		ps.headMalformed = pc.HeadMalformed
		if h := pc.Head; h != nil {
			ps.head = &AnchorPointer{RootID: h.RootID, ToSeq: h.ToSeq, NotaryTsTo: h.NotaryTsTo, HeadTs: h.HeadTs}
		}
	}
}
