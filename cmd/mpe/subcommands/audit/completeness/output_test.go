//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/stretchr/testify/require"
)

// A scan that failed after raising findings is reported as ABORTED, never
// presented as a complete scan.
func TestPrintResultMarksAborted(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printResult(&buf, scan.Result{ExitCode: 2, Aborted: true, FindingsTotal: 1})
	require.Contains(t, buf.String(), "ABORTED")
	require.Contains(t, buf.String(), "lower bound")

	buf.Reset()
	printResult(&buf, scan.Result{ExitCode: 2, FindingsTotal: 1})
	require.NotContains(t, buf.String(), "ABORTED")
}

// A partition's head age is reported in both formats; nothing is printed for a
// partition with no usable head.
func TestPrintResultReportsHeadAge(t *testing.T) {
	t.Parallel()
	age := int64(90_000)
	r := scan.Result{Partitions: []scan.PartitionSummary{{Partition: 0, HeadAgeMs: &age}, {Partition: 1}}}
	var buf bytes.Buffer
	printResult(&buf, r)
	require.Contains(t, buf.String(), "head age (informational): 1m30s")
	require.Equal(t, 1, strings.Count(buf.String(), "head age"))

	buf.Reset()
	require.NoError(t, printJSONResult(&buf, &builtConfig{}, r, ""))
	require.Contains(t, buf.String(), `"head_age_ms": 90000`)
	require.Equal(t, 1, strings.Count(buf.String(), "head_age_ms"))
}

// Finding text comes from the anchor and the notary. encoding/json leaves DEL,
// C1 controls and bidi overrides raw, so every machine-readable output escapes
// them: they must not reach a terminal or reorder what a reader sees.
func TestMachineReadableOutputEscapesUntrustedText(t *testing.T) {
	t.Parallel()
	const hostile = "evil\u202e\u009b\u007f end"
	f := scan.Finding{Kind: scan.KindChain, RootID: hostile, Detail: "d " + hostile}

	var buf bytes.Buffer
	require.NoError(t, printJSONResult(&buf, &builtConfig{}, scan.Result{ExitCode: 2, FindingsTotal: 1, Findings: []scan.Finding{f}}, ""))
	for _, raw := range []string{"\u202e", "\u009b", "\u007f"} {
		require.NotContains(t, buf.String(), raw)
	}
	require.Contains(t, buf.String(), `evil\u202e\u009b\u007f end`)

	path := filepath.Join(t.TempDir(), "findings.ndjson")
	sink, err := openNDJSONSink(path)
	require.NoError(t, err)
	require.NoError(t, sink.WriteFinding(f))
	require.NoError(t, sink.Close())
	b, err := os.ReadFile(path) // #nosec G304 -- a path made by this test
	require.NoError(t, err)
	for _, raw := range []string{"\u202e", "\u009b", "\u007f"} {
		require.NotContains(t, string(b), raw)
	}
	require.Equal(t, 1, strings.Count(string(b), "\n"), "one finding, one line")
	var back scan.Finding
	require.NoError(t, json.Unmarshal(b, &back), "the escapes are valid JSON")
	require.Equal(t, hostile, back.RootID)
}
