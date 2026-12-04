//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

// This file holds the checks on output paths and on the trusted clock.

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/urfave/cli/v3"
)

// rejectSharedOutputPaths fails when two of --findings-out, --checkpoint and
// --output name the same file. The checkpoint's atomic rename would replace a
// findings file the sink is still writing into (the findings then exist only in
// an unlinked file while the report says they were streamed there), and a
// counter-example for a path another output already created is dropped after
// the scan has run. The default --output path is a fresh timestamp and cannot
// collide, so only explicit paths are compared.
func rejectSharedOutputPaths(cmd *cli.Command) error {
	outs := []struct{ flag, path string }{
		{"--findings-out", cmd.String("findings-out")},
		{"--checkpoint", cmd.String("checkpoint")},
		{"--output", cmd.String("output")},
	}
	for i := range outs {
		for j := i + 1; j < len(outs); j++ {
			if outs[i].path != "" && outs[j].path != "" && sameFilePath(outs[i].path, outs[j].path) {
				return fmt.Errorf("%s and %s name the same file (%s): each output needs its own path, or one would overwrite the other", outs[i].flag, outs[j].flag, outs[i].path)
			}
		}
	}
	return nil
}

// sameFilePath reports whether a and b name one file: the same absolute path
// once the directory's symlinks are resolved, or, when both exist, the same
// file on disk (a symlinked or hard-linked name).
func sameFilePath(a, b string) bool {
	if canonicalPath(a) == canonicalPath(b) {
		return true
	}
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

// canonicalPath makes p absolute and clean and resolves symlinks in its
// directory (the file itself may not exist yet).
func canonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	dir, base := filepath.Split(abs)
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	return filepath.Join(dir, base)
}

// maxTrustedNowSkew is how far ahead of this machine's clock --trusted-now may
// be without --allow-future-trusted-now: enough for ordinary skew, far less than
// any retention period.
const maxTrustedNowSkew = 5 * time.Minute

// checkFutureTrustedNow refuses a trusted time ahead of the local clock. A
// later "now" is the dangerous direction: retention floors pass, so absent
// records become "authorized", and S3 object locks look expired, so a deleted
// object is excused as ordinary expiry; both end in a clean exit. (An earlier
// "now" is not simply stricter: it makes the anchor head look younger, so the
// freshness check passes more readily.) When the override is given it returns a
// warning saying what is being accepted.
func checkFutureTrustedNow(trustedNowMs int64, now time.Time, allow bool) (warning string, err error) {
	// Compare in milliseconds: converting a huge gap to a time.Duration (int64
	// nanoseconds) overflows past ~292 years and would wrap negative.
	aheadMs := trustedNowMs - now.UnixMilli()
	if aheadMs <= maxTrustedNowSkew.Milliseconds() {
		return "", nil
	}
	what := fmt.Sprintf("--trusted-now %s is %s ahead of this machine's clock (%s)",
		time.UnixMilli(trustedNowMs).UTC().Format(time.RFC3339), humanAheadMs(aheadMs), now.UTC().Format(time.RFC3339))
	if allow {
		return what + " (--allow-future-trusted-now): retention floors and S3 object-lock expiry are judged against it, so absences up to that time are excused", nil
	}
	return "", fmt.Errorf("%s. A trusted time in the future makes retention floors pass and S3 object locks look expired, so deleted records would be excused without a finding. Check it for a typo, or pass --allow-future-trusted-now if this machine's clock is known to be behind", what)
}

// humanAheadMs renders a millisecond gap without converting it to a
// time.Duration, which would overflow for gaps beyond ~292 years.
func humanAheadMs(ms int64) string {
	const dayMs = int64(24 * time.Hour / time.Millisecond)
	if ms >= 2*dayMs {
		return fmt.Sprintf("%dd", ms/dayMs)
	}
	return humanAhead(time.Duration(ms) * time.Millisecond)
}

// humanAhead renders a duration for a message: days once it is over two days.
func humanAhead(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%dd", int64(d/(24*time.Hour)))
	}
	return d.Round(time.Second).String()
}
