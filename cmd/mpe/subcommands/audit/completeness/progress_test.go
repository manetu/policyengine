//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseProgressMode(t *testing.T) {
	for in, want := range map[string]string{"": "auto", "AUTO": "auto", " tui ": "tui", "plain": "plain", "none": "none"} {
		got, err := parseProgressMode(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	_, err := parseProgressMode("fancy")
	require.Error(t, err)
}

func TestResolveProgressModeAutoOnNonTerminalIsPlain(t *testing.T) {
	assert.Equal(t, progressPlain, resolveProgressMode(progressAuto, &bytes.Buffer{}))
	assert.Equal(t, progressTUI, resolveProgressMode(progressTUI, &bytes.Buffer{}))
	assert.Equal(t, progressNone, resolveProgressMode(progressNone, &bytes.Buffer{}))
}

func sampleSnapshot() scan.ProgressSnapshot {
	return scan.ProgressSnapshot{
		Elapsed: 90 * time.Second, Fraction: 0.4, ETA: 135 * time.Second, ETAKnown: true,
		PartitionsDone: 1, RootsTotal: 10, RootsDone: 4, RecordsCensused: 2000, RecordsVerified: 1500,
		Bytes: 3 << 20, Findings: 1,
		Partitions: []scan.PartitionProgress{
			{Partition: 0, Phase: scan.PhaseDone, Fraction: 1, NotaryTsTo: 1796100000000},
			{Partition: 1, Phase: scan.PhaseRecords, Fraction: 0.3, RootsTotal: 5, RootsDone: 2, NotaryTsTo: 1796000000000},
			{Partition: 2, Phase: scan.PhasePending},
		},
		RecentFindings: []scan.Finding{{Kind: "chain", Partition: 1, Detail: "broken\x1b[2K\rRESULT: OK"}},
	}
}

func TestPlainLine(t *testing.T) {
	line := plainLine(sampleSnapshot())
	assert.NotContains(t, line, "\n")
	for _, want := range []string{"progress: 40.0%", "elapsed=1m30s", "eta=2m15s", "partitions=1/3", "roots=4/10",
		"records_censused=2000", "records_verified=1500", "bytes=3.0MiB", "findings=1", "notary_ts_to="} {
		assert.Contains(t, line, want)
	}
	assert.Contains(t, plainLine(scan.ProgressSnapshot{}), "eta=unknown")
}

func TestRenderTUIBoundedAndSanitized(t *testing.T) {
	lines := renderTUI(sampleSnapshot(), 60)
	require.NotEmpty(t, lines)
	for _, l := range lines {
		assert.LessOrEqual(t, utf8.RuneCountInString(l), 59, l)
		assert.NotContains(t, l, "\x1b")
		assert.NotContains(t, l, "\r")
	}
	joined := strings.Join(lines, "\n")
	assert.Contains(t, joined, "p1")
	assert.Contains(t, joined, "[chain]")
	assert.Contains(t, joined, "more partition(s)")
}

func TestRenderTUICapsPartitionRows(t *testing.T) {
	s := scan.ProgressSnapshot{}
	for i := 0; i < 100; i++ {
		s.Partitions = append(s.Partitions, scan.PartitionProgress{Partition: i, Phase: scan.PhaseRecords})
	}
	lines := renderTUI(s, 100)
	assert.Less(t, len(lines), 40)
	assert.Contains(t, strings.Join(lines, "\n"), "88 more partition(s)")
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestStartProgressPlainLogsPeriodically(t *testing.T) {
	var buf lockedBuffer
	stop := startProgress(progressPlain, &buf, scan.NewProgress(0, 100), 10*time.Millisecond)
	require.Eventually(t, func() bool { return strings.Count(buf.String(), "progress:") >= 2 }, 2*time.Second, 5*time.Millisecond)
	stop()
	stop() // idempotent
	n := strings.Count(buf.String(), "progress:")
	time.Sleep(40 * time.Millisecond)
	assert.Equal(t, n, strings.Count(buf.String(), "progress:"), "no output after stop")
	assert.NotContains(t, buf.String(), "\x1b")
}

func TestStartProgressNoneWritesNothing(t *testing.T) {
	var buf lockedBuffer
	stop := startProgress(progressNone, &buf, scan.NewProgress(0, 100), time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	stop()
	assert.Empty(t, buf.String())
}

func TestStartProgressTUIDrawsAndErasesOnStop(t *testing.T) {
	var buf lockedBuffer
	stop := startProgress(progressTUI, &buf, scan.NewProgress(0, 100), 0)
	require.Eventually(t, func() bool { return strings.Contains(buf.String(), "Scanning") }, 3*time.Second, 10*time.Millisecond)
	stop()
	out := buf.String()
	assert.True(t, strings.HasPrefix(out, ansiHideCursor))
	assert.True(t, strings.HasSuffix(out, ansiShowCursor), "cursor restored")
	assert.Contains(t, out, ansiClearToEnd)
}

func TestBuildConfigProgressFlags(t *testing.T) {
	dir := t.TempDir()
	args := append(baseArgs(t, dir),
		"--anchor-type", "s3", "--s3-bucket", "b", "--s3-region", "us-east-1",
		"--s3-access-key-id", "k", "--s3-secret-access-key", "s",
		"--progress", "plain", "--progress-interval", "30s")
	built, err := buildConfig(t.Context(), parsedCmd(t, args...))
	require.NoError(t, err)
	assert.Equal(t, progressPlain, built.progress)
	assert.Equal(t, 30*time.Second, built.progressInterval)

	for _, bad := range [][]string{{"--progress", "fancy"}, {"--progress-interval", "-1s"}} {
		_, err := buildConfig(t.Context(), parsedCmd(t, append(args[:len(args):len(args)], bad...)...))
		require.Error(t, err, bad)
	}
}

func TestFormatHelpers(t *testing.T) {
	assert.Equal(t, "0B", fmtBytes(0))
	assert.Equal(t, "1.5KiB", fmtBytes(1536))
	assert.Equal(t, "5s", fmtDuration(5*time.Second))
	assert.Equal(t, "1h02m03s", fmtDuration(time.Hour+2*time.Minute+3*time.Second))
	assert.Equal(t, "[##--]", bar(0.5, 4))
	assert.Equal(t, "[----]", bar(-1, 4))
	assert.Equal(t, "[####]", bar(2, 4))
}
