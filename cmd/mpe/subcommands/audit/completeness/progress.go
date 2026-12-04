//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/internal/cli/verifyio"
	"golang.org/x/term"
)

// Progress modes accepted by --progress.
const (
	progressAuto  = "auto"
	progressTUI   = "tui"
	progressPlain = "plain"
	progressNone  = "none"
)

const (
	defaultProgressInterval = 10 * time.Second
	tuiRefresh              = 500 * time.Millisecond
	tuiMaxPartitionRows     = 12
	tuiMaxFindingRows       = 5
	tuiDefaultWidth         = 80
)

// parseProgressMode validates the --progress value; empty means auto.
func parseProgressMode(raw string) (string, error) {
	switch m := strings.ToLower(strings.TrimSpace(raw)); m {
	case "":
		return progressAuto, nil
	case progressAuto, progressTUI, progressPlain, progressNone:
		return m, nil
	default:
		return "", fmt.Errorf("invalid --progress %q (must be auto, tui, plain or none)", raw)
	}
}

// resolveProgressMode turns auto into tui on a terminal and plain otherwise.
func resolveProgressMode(mode string, w io.Writer) string {
	if mode != progressAuto {
		return mode
	}
	if terminalWidth(w) > 0 {
		return progressTUI
	}
	return progressPlain
}

// terminalWidth returns w's column count when w is a terminal, else 0.
func terminalWidth(w io.Writer) int {
	f, ok := w.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return 0
	}
	if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
		return cols
	}
	return tuiDefaultWidth
}

// startProgress launches the renderer for mode on w and returns a stop
// function that ends it (and, for the TUI, erases the live display so the
// report that follows prints cleanly). It is safe to call stop more than once.
func startProgress(mode string, w io.Writer, p *scan.Progress, interval time.Duration) (stop func()) {
	mode = resolveProgressMode(mode, w)
	if mode == progressNone || p == nil {
		return func() {}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	switch mode {
	case progressTUI:
		width := terminalWidth(w)
		if width == 0 {
			width = tuiDefaultWidth // forced tui on a non-terminal writer
		}
		go func() { defer wg.Done(); runTUI(w, p, width, done) }()
	default:
		if interval <= 0 {
			interval = defaultProgressInterval
		}
		go func() { defer wg.Done(); runPlain(w, p, interval, done) }()
	}
	var once sync.Once
	return func() { once.Do(func() { close(done); wg.Wait() }) }
}

func runPlain(w io.Writer, p *scan.Progress, interval time.Duration, done <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			mustFprintf(w, "%s\n", plainLine(p.Snapshot()))
		}
	}
}

// plainLine is one self-contained log line: no escape codes, stable key=value
// fields so a CI log or nohup.out stays greppable.
func plainLine(s scan.ProgressSnapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "progress: %.1f%% elapsed=%s eta=%s partitions=%d/%d roots=%d/%d records_censused=%d records_verified=%d bytes=%s findings=%d",
		s.Fraction*100, fmtDuration(s.Elapsed), fmtETA(s), s.PartitionsDone, len(s.Partitions),
		s.RootsDone, s.RootsTotal, s.RecordsCensused, s.RecordsVerified, fmtBytes(s.Bytes), s.Findings)
	if ts := currentTs(s); ts > 0 {
		fmt.Fprintf(&b, " notary_ts_to=%s", formatMillis(ts))
	}
	return b.String()
}

// currentTs is the earliest window position among partitions still running
// (the scan's trailing edge), or the latest position when all are done.
func currentTs(s scan.ProgressSnapshot) int64 {
	var min, max int64
	for _, pp := range s.Partitions {
		if pp.NotaryTsTo > max {
			max = pp.NotaryTsTo
		}
		if pp.Phase != scan.PhaseDone && pp.NotaryTsTo > 0 && (min == 0 || pp.NotaryTsTo < min) {
			min = pp.NotaryTsTo
		}
	}
	if min > 0 {
		return min
	}
	return max
}

const (
	ansiClearToEnd = "\x1b[J"
	ansiHideCursor = "\x1b[?25l"
	ansiShowCursor = "\x1b[?25h"
)

func ansiUp(n int) string { return fmt.Sprintf("\x1b[%dA", n) }

func runTUI(w io.Writer, p *scan.Progress, width int, done <-chan struct{}) {
	mustFprintf(w, "%s", ansiHideCursor)
	t := time.NewTicker(tuiRefresh)
	defer t.Stop()
	prevLines := 0
	draw := func() {
		lines := renderTUI(p.Snapshot(), width)
		var b strings.Builder
		if prevLines > 0 {
			b.WriteString(ansiUp(prevLines)) // back to the frame's first line (column 0: every line ends in \n)
			b.WriteString("\r")
		}
		b.WriteString(ansiClearToEnd)
		for _, l := range lines {
			b.WriteString(l)
			b.WriteString("\n")
		}
		mustFprintf(w, "%s", b.String())
		prevLines = len(lines)
	}
	for {
		select {
		case <-done:
			// Erase the live frame; the final report carries the result.
			if prevLines > 0 {
				mustFprintf(w, "%s\r%s", ansiUp(prevLines), ansiClearToEnd)
			}
			mustFprintf(w, "%s", ansiShowCursor)
			return
		case <-t.C:
			draw()
		}
	}
}

// renderTUI lays out one frame: an overall bar, counters, a row per active
// partition (bounded), and the latest findings. Every line is at most width-1
// columns so a redraw never wraps.
func renderTUI(s scan.ProgressSnapshot, width int) []string {
	maxw := width - 1
	var lines []string
	add := func(format string, a ...any) { lines = append(lines, clip(fmt.Sprintf(format, a...), maxw)) }

	add("Scanning  %s  %s", bar(s.Fraction, 30), fmt.Sprintf("%5.1f%%", s.Fraction*100))
	rate := ""
	if s.Elapsed > 0 {
		rate = fmt.Sprintf("%s rec/s  %s/s", fmtCount(float64(s.RecordsVerified)/s.Elapsed.Seconds()), fmtBytes(int64(float64(s.Bytes)/s.Elapsed.Seconds())))
	}
	add("elapsed %s  eta %s  %s", fmtDuration(s.Elapsed), fmtETA(s), rate)
	add("partitions %d/%d  roots %d/%d  records %d counted, %d verified  %s read",
		s.PartitionsDone, len(s.Partitions), s.RootsDone, s.RootsTotal, s.RecordsCensused, s.RecordsVerified, fmtBytes(s.Bytes))
	if ts := currentTs(s); ts > 0 {
		add("window position (notary_ts_to) %s", formatMillis(ts))
	}

	// Running partitions first, then pending, then done; capped.
	var shown []scan.PartitionProgress
	for _, group := range []func(string) bool{
		func(ph string) bool { return ph != scan.PhaseDone && ph != scan.PhasePending },
		func(ph string) bool { return ph == scan.PhasePending },
	} {
		for _, pp := range s.Partitions {
			if group(pp.Phase) {
				shown = append(shown, pp)
			}
		}
	}
	hidden := len(s.Partitions) - len(shown) // done partitions
	if len(shown) > tuiMaxPartitionRows {
		hidden += len(shown) - tuiMaxPartitionRows
		shown = shown[:tuiMaxPartitionRows]
	}
	for _, pp := range shown {
		add("  p%-4d %s %5.1f%%  %-18s roots %d/%d  rec %d/%d  %s  findings %d",
			pp.Partition, bar(pp.Fraction, 16), pp.Fraction*100, pp.Phase, pp.RootsDone, pp.RootsTotal,
			pp.RecordsVerified, pp.RecordsCensused, fmtBytes(pp.Bytes), pp.Findings)
	}
	if hidden > 0 {
		add("  … %d more partition(s) (done or queued)", hidden)
	}

	add("findings: %d", s.Findings)
	recent := s.RecentFindings
	if len(recent) > tuiMaxFindingRows {
		recent = recent[len(recent)-tuiMaxFindingRows:]
	}
	for _, f := range recent {
		// Finding text comes from a possibly-compromised service: sanitize it
		// so it cannot inject terminal escapes into the live display.
		add("  ! [%s] p%d %s", verifyio.Sanitize(string(f.Kind)), f.Partition, oneLine(verifyio.Sanitize(f.Detail)))
	}
	return lines
}

func bar(frac float64, width int) string {
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	n := int(frac * float64(width))
	return "[" + strings.Repeat("#", n) + strings.Repeat("-", width-n) + "]"
}

// clip truncates s to at most max runes, marking the cut.
func clip(s string, max int) string {
	r := []rune(s)
	if max < 2 || len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func fmtETA(s scan.ProgressSnapshot) string {
	if !s.ETAKnown {
		return "unknown"
	}
	return fmtDuration(s.ETA)
}

func fmtDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d / time.Hour)
	m := int(d % time.Hour / time.Minute)
	sec := int(d % time.Minute / time.Second)
	if h > 0 {
		return fmt.Sprintf("%dh%02dm%02ds", h, m, sec)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%02ds", m, sec)
	}
	return fmt.Sprintf("%ds", sec)
}

func fmtBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func fmtCount(f float64) string {
	if f >= 1000 {
		return fmt.Sprintf("%.1fk", f/1000)
	}
	return fmt.Sprintf("%.0f", f)
}
