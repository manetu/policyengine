//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/manetu/policyengine/internal/audit/scan"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// reservedOutput is the --output file, created exclusively before the scan
// starts. The counter-example is only known once the scan ends, but the place to
// put it must not turn out to be missing hours in: creating the real file up
// front proves the directory exists and is writable, refuses a path that is
// already taken, and leaves no window for something else to take it before the
// write. Most scans have no counter-example, so the placeholder is removed
// again unless a bundle was written into it. A run that is killed outright
// leaves the empty file behind, which the next run reports (see reserveOutput).
type reservedOutput struct {
	path string
	f    *os.File
	info os.FileInfo // the file as created, to remove only that file later
	done bool        // a bundle was written, or the placeholder was discarded
}

// openExclusive creates path exclusively (mode 0600). O_EXCL also refuses a
// symlink at path, dangling or not, so it is never followed.
func openExclusive(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- CLI intentionally writes to the user-provided path
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			msg := fmt.Sprintf("--output %s already exists; refusing to overwrite prior evidence (move it or choose another path)", path)
			if st, serr := os.Lstat(path); serr == nil && st.Mode().IsRegular() && st.Size() == 0 {
				msg += "; it is empty, so it may be a leftover from a run that was killed: delete it if so"
			}
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("--output %s: %w", path, err)
	}
	return f, nil
}

// reserveOutput creates path exclusively (mode 0600) and holds it open.
func reserveOutput(path string) (*reservedOutput, error) {
	f, err := openExclusive(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("--output %s: %w", path, err)
	}
	return &reservedOutput{path: path, f: f, info: info}, nil
}

// lazyOutput holds a default (not user-chosen) --output path without touching
// the filesystem: the file is created exclusively only if a counter-example is
// actually written. A clean scan therefore needs no writable working directory.
func lazyOutput(path string) *reservedOutput {
	return &reservedOutput{path: path}
}

// Write stores bundle in the reserved file, syncs and closes it. If it fails the
// file is not kept: Discard removes it, so no truncated bundle is left behind.
func (r *reservedOutput) Write(bundle *notaryv1.VerificationBundle) error {
	data, err := scan.EncodeCounterExampleBundle(bundle)
	if err != nil {
		return err
	}
	if r.f == nil { // lazy: create now, exclusively
		f, err := openExclusive(r.path)
		if err != nil {
			return err
		}
		r.f = f
		r.info, _ = f.Stat() // so Discard removes only this file if the write fails
	}
	if _, err := r.f.Write(data); err != nil {
		return fmt.Errorf("scan: write-counter-example-bundle: write failed: %w", err)
	}
	if err := r.f.Sync(); err != nil {
		return fmt.Errorf("scan: write-counter-example-bundle: write failed: %w", err)
	}
	if err := r.f.Close(); err != nil {
		return fmt.Errorf("scan: write-counter-example-bundle: write failed: %w", err)
	}
	r.done = true
	return nil
}

// Discard closes and removes the placeholder unless a bundle was written. It is
// safe to call more than once and on a nil receiver, and removes only the file
// it created: if something else has taken the path since, that is left alone.
func (r *reservedOutput) Discard() {
	if r == nil || r.done {
		return
	}
	r.done = true
	if r.f == nil { // lazy and never created: nothing to remove
		return
	}
	_ = r.f.Close()
	if now, err := os.Lstat(r.path); err == nil && r.info != nil && os.SameFile(r.info, now) {
		_ = os.Remove(r.path)
	}
}
