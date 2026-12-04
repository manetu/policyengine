//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// recentFindingsKept is how many of the latest findings a Progress remembers
// for a live display.
const recentFindingsKept = 8

// Window-position weights of a partition's two passes: the root checks
// (signature, chain, anchor proof) and the leaf census plus record
// verification, which moves far more data.
const (
	rootPassWeight = 0.25
	leafPassWeight = 0.75
)

// Progress is a concurrency-safe tracker the scan updates as it runs
// (Config.Progress). A renderer polls Snapshot, so a slow terminal can never
// stall the scan. All methods are safe on a nil *Progress, which is how a
// scan without progress reporting runs.
type Progress struct {
	mu       sync.Mutex
	fromTS   int64
	toTS     int64
	started  time.Time
	parts    map[int]*partProgress
	recent   []Finding
	findings atomic.Int64
	now      func() time.Time
}

// partProgress is one partition's live counters.
type partProgress struct {
	partition       int
	phase           atomic.Value // string
	rootsTotal      atomic.Int64
	rootsDone       atomic.Int64
	recordsCensused atomic.Int64
	recordsVerified atomic.Int64
	bytes           atomic.Int64
	findings        atomic.Int64
	rootPassTs      atomic.Int64 // notary_ts_to of the last root checked
	leafPassTs      atomic.Int64 // notary_ts_to of the last leaf root verified
	rootPassDone    atomic.Bool
	leafPassDone    atomic.Bool
}

// Partition phases reported in PartitionProgress.Phase.
const (
	PhasePending   = "pending"
	PhaseEnumerate = "enumerating"
	PhaseRoots     = "checking roots"
	PhaseRecords   = "verifying records"
	PhaseDone      = "done"
)

// NewProgress returns a tracker for a scan of [fromTS, toTS) (epoch ms).
func NewProgress(fromTS, toTS int64) *Progress {
	return &Progress{fromTS: fromTS, toTS: toTS, started: time.Now(), parts: map[int]*partProgress{}, now: time.Now}
}

// PartitionProgress is a point-in-time view of one partition.
type PartitionProgress struct {
	Partition       int     `json:"partition"`
	Phase           string  `json:"phase"`
	RootsTotal      int64   `json:"roots_total"` // roots discovered so far; grows while the partition streams
	RootsDone       int64   `json:"roots_done"`
	RecordsCensused int64   `json:"records_censused"`
	RecordsVerified int64   `json:"records_verified"`
	Bytes           int64   `json:"bytes"`
	Findings        int64   `json:"findings"`
	NotaryTsTo      int64   `json:"notary_ts_to"` // the scan's current position in the window (0 if none yet)
	Fraction        float64 `json:"fraction"`     // 0..1, position within the window
}

// ProgressSnapshot is a point-in-time view of the whole scan.
type ProgressSnapshot struct {
	Elapsed         time.Duration
	Partitions      []PartitionProgress // ascending partition order
	PartitionsDone  int
	RootsTotal      int64
	RootsDone       int64
	RecordsCensused int64
	RecordsVerified int64
	Bytes           int64
	Findings        int64
	Fraction        float64       // overall, 0..1: the mean of the partitions' window positions
	ETA             time.Duration // estimated time left; 0 when unknown (see ETAKnown)
	ETAKnown        bool
	RecentFindings  []Finding // oldest first
}

func (p *Progress) part(partition int) *partProgress {
	p.mu.Lock()
	defer p.mu.Unlock()
	pp, ok := p.parts[partition]
	if !ok {
		pp = &partProgress{partition: partition}
		pp.phase.Store(PhasePending)
		p.parts[partition] = pp
	}
	return pp
}

// reset forgets all partition state ahead of the all-partitions re-run over a
// wider set, mirroring the findings reset. Elapsed time keeps running.
func (p *Progress) reset(partitions []int) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.parts = map[int]*partProgress{}
	p.recent = nil
	p.mu.Unlock()
	p.findings.Store(0)
	for _, pi := range partitions {
		p.part(pi)
	}
}

// register pre-registers partitions so the overall fraction and ETA count
// partitions that are queued behind the concurrency limit, not only the ones
// whose goroutine has started. Unlike reset it keeps all other state.
func (p *Progress) register(partitions []int) {
	if p == nil {
		return
	}
	for _, pi := range partitions {
		p.part(pi)
	}
}

func (p *Progress) setPhase(partition int, phase string) {
	if p == nil {
		return
	}
	p.part(partition).phase.Store(phase)
}

// rootDiscovered counts one more root the partition's stream has produced.
// The total is not known up front: the roots are streamed, never listed first.
func (p *Progress) rootDiscovered(partition int) {
	if p == nil {
		return
	}
	p.part(partition).rootsTotal.Add(1)
}

func (p *Progress) rootChecked(partition int, notaryTsTo int64) {
	if p == nil {
		return
	}
	p.part(partition).rootPassTs.Store(notaryTsTo)
}

func (p *Progress) rootPassFinished(partition int) {
	if p == nil {
		return
	}
	p.part(partition).rootPassDone.Store(true)
}

// heartbeatRootDone records a heartbeat root, which has no leaves and so
// needs no further work, as done.
func (p *Progress) heartbeatRootDone(partition int) {
	if p == nil {
		return
	}
	p.part(partition).rootsDone.Add(1)
}

func (p *Progress) censused(partition, leaves int) {
	if p == nil {
		return
	}
	p.part(partition).recordsCensused.Add(int64(leaves))
}

func (p *Progress) recordVerified(partition, bytes int) {
	if p == nil {
		return
	}
	pp := p.part(partition)
	pp.recordsVerified.Add(1)
	pp.bytes.Add(int64(bytes))
}

func (p *Progress) leafRootDone(partition int, notaryTsTo int64) {
	if p == nil {
		return
	}
	pp := p.part(partition)
	pp.rootsDone.Add(1)
	if notaryTsTo > 0 {
		pp.leafPassTs.Store(notaryTsTo)
	}
}

// restored seeds a partition's counters from an earlier run's checkpoint.
func (p *Progress) restored(partition int, pc PartitionCheckpoint) {
	if p == nil {
		return
	}
	pp := p.part(partition)
	pp.rootsTotal.Add(int64(pc.RootsWalked))
	pp.rootsDone.Add(int64(pc.RootsWalked))
	pp.recordsCensused.Add(int64(pc.LeavesCensused))
	pp.recordsVerified.Add(int64(pc.RecordsContentVerified))
	pp.findings.Add(int64(pc.FindingsTotal))
	p.findings.Add(int64(pc.FindingsTotal))
	if pc.Boundary != nil {
		pp.rootPassTs.Store(pc.Boundary.NotaryTsTo)
		pp.leafPassTs.Store(pc.Boundary.NotaryTsTo)
	}
}

func (p *Progress) partitionDone(partition int) {
	if p == nil {
		return
	}
	pp := p.part(partition)
	pp.rootPassDone.Store(true)
	pp.leafPassDone.Store(true)
	pp.phase.Store(PhaseDone)
}

// finding is called by the findings collector for every finding raised.
func (p *Progress) finding(f Finding) {
	if p == nil {
		return
	}
	p.findings.Add(1)
	p.part(f.Partition).findings.Add(1)
	p.mu.Lock()
	p.recent = append(p.recent, f)
	if len(p.recent) > recentFindingsKept {
		p.recent = append(p.recent[:0], p.recent[len(p.recent)-recentFindingsKept:]...)
	}
	p.mu.Unlock()
}

// windowFraction maps a notary_ts position onto [0, 1] within the window.
func (p *Progress) windowFraction(ts int64) float64 {
	if ts <= p.fromTS || p.toTS <= p.fromTS {
		return 0
	}
	if ts >= p.toTS {
		return 1
	}
	return float64(ts-p.fromTS) / float64(p.toTS-p.fromTS)
}

func (p *Progress) partitionFraction(pp *partProgress) float64 {
	if pp.phase.Load() == PhaseDone {
		return 1
	}
	frac := func(done bool, ts int64) float64 {
		if done {
			return 1
		}
		return p.windowFraction(ts)
	}
	return rootPassWeight*frac(pp.rootPassDone.Load(), pp.rootPassTs.Load()) +
		leafPassWeight*frac(pp.leafPassDone.Load(), pp.leafPassTs.Load())
}

// Snapshot returns the current state. ETA extrapolates the elapsed time over
// the fraction of the window covered so far, so it is unknown until some
// position has been reached.
func (p *Progress) Snapshot() ProgressSnapshot {
	if p == nil {
		return ProgressSnapshot{}
	}
	p.mu.Lock()
	parts := make([]*partProgress, 0, len(p.parts))
	for _, pp := range p.parts {
		parts = append(parts, pp)
	}
	recent := append([]Finding(nil), p.recent...)
	p.mu.Unlock()
	sort.Slice(parts, func(i, j int) bool { return parts[i].partition < parts[j].partition })

	s := ProgressSnapshot{Elapsed: p.now().Sub(p.started), Findings: p.findings.Load(), RecentFindings: recent}
	var sum float64
	for _, pp := range parts {
		phase, _ := pp.phase.Load().(string)
		pv := PartitionProgress{
			Partition:       pp.partition,
			Phase:           phase,
			RootsTotal:      pp.rootsTotal.Load(),
			RootsDone:       pp.rootsDone.Load(),
			RecordsCensused: pp.recordsCensused.Load(),
			RecordsVerified: pp.recordsVerified.Load(),
			Bytes:           pp.bytes.Load(),
			Findings:        pp.findings.Load(),
			NotaryTsTo:      max(pp.leafPassTs.Load(), pp.rootPassTs.Load()),
			Fraction:        p.partitionFraction(pp),
		}
		if phase == PhaseDone {
			s.PartitionsDone++
		}
		s.RootsTotal += pv.RootsTotal
		s.RootsDone += pv.RootsDone
		s.RecordsCensused += pv.RecordsCensused
		s.RecordsVerified += pv.RecordsVerified
		s.Bytes += pv.Bytes
		sum += pv.Fraction
		s.Partitions = append(s.Partitions, pv)
	}
	if len(parts) > 0 {
		s.Fraction = sum / float64(len(parts))
	}
	if s.Fraction >= 1 {
		s.ETAKnown = true
	} else if s.Fraction > 0 && s.Elapsed > 0 {
		s.ETA = time.Duration(float64(s.Elapsed) * (1 - s.Fraction) / s.Fraction)
		s.ETAKnown = true
	}
	return s
}
