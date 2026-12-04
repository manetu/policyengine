//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/internal/cli/verifyio"
)

// ndjsonSink streams findings to a file, one JSON object per line. It
// implements scan.DurableFindingSink; the scan serializes WriteFinding calls.
//
// Each finding is written to the file at once, not buffered: a checkpoint may
// move past the root that raised it, so a finding held in this process's memory
// would be lost, and never raised again, if the process were killed. Sync forces
// the written findings to stable storage before a checkpoint is written.
type ndjsonSink struct {
	path string
	f    *os.File
}

// openNDJSONSink creates path, refusing to overwrite an existing file (a
// findings stream is evidence, like a counter-example bundle).
func openNDJSONSink(path string) (*ndjsonSink, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- CLI intentionally writes to the user-provided path
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("--findings-out %s already exists; refusing to overwrite (move it or choose another path)", path)
		}
		return nil, fmt.Errorf("--findings-out: %w", err)
	}
	return &ndjsonSink{path: path, f: f}, nil
}

// WriteFinding appends f as one line. Its text comes from the anchor and the
// notary, so non-printable characters are escaped, as in the JSON report.
func (s *ndjsonSink) WriteFinding(f scan.Finding) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	_, err = s.f.WriteString(verifyio.EscapeJSONUnprintable(string(b)) + "\n")
	return err
}

// Sync forces everything written so far to stable storage.
func (s *ndjsonSink) Sync() error { return s.f.Sync() }

// Reset discards everything written so far (the all-partitions scan re-runs
// over a wider set and would otherwise stream duplicates).
func (s *ndjsonSink) Reset() error {
	if err := s.f.Truncate(0); err != nil {
		return err
	}
	_, err := s.f.Seek(0, 0)
	return err
}

// Close syncs and closes the file.
func (s *ndjsonSink) Close() error {
	err := s.f.Sync()
	if cerr := s.f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("--findings-out %s: %w", s.path, err)
	}
	return nil
}
