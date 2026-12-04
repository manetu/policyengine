//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func runInspect(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var captured *cli.Command
	cmd := &cli.Command{
		Name: "inspect",
		// Fresh flag instances: flags carry parsed state, so sharing the global
		// slice between parallel tests would leak --json across them.
		Flags: []cli.Flag{&cli.BoolFlag{Name: "json"}},
		Action: func(_ context.Context, c *cli.Command) error {
			captured = c
			return nil
		},
	}
	require.NoError(t, cmd.Run(context.Background(), append([]string{"inspect"}, args...)))
	var out, errb bytes.Buffer
	code = RunInspect(captured, &out, &errb)
	return code, out.String(), errb.String()
}

func inspectBundleFile(t *testing.T, b *notaryv1.VerificationBundle) string {
	t.Helper()
	return writeTempFile(t, t.TempDir(), "bundle.mpeb", evidencetest.Marshal(b))
}

func TestInspect_TextIsLabelledNonAuthoritative(t *testing.T) {
	t.Parallel()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	code, stdout, stderr := runInspect(t, inspectBundleFile(t, evidencetest.NewBundle(batch)))
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "NON-AUTHORITATIVE")
	require.Contains(t, stdout, "Record 1/2 (non-authoritative): id=rec-a")
	require.Contains(t, stdout, "Record 2/2 (non-authoritative): id=rec-b")
	require.Contains(t, stdout, "AccessRecord (decoded from record_pb, unverified)")
	require.Contains(t, stdout, "signature NOT checked")
	require.Contains(t, stdout, "payload (decoded, unverified)")
	require.Contains(t, stdout, batch.RootID)
	require.NotContains(t, stdout, "VERIFIED")
}

func TestInspect_JSON(t *testing.T) {
	t.Parallel()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_256)
	code, stdout, stderr := runInspect(t, "--json", inspectBundleFile(t, evidencetest.NewBundle(batch)))
	require.Equal(t, 0, code, stderr)
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &doc))
	require.Equal(t, false, doc["authoritative"])
	require.Contains(t, doc["notice"], "NON-AUTHORITATIVE")
	require.Len(t, doc["records"], 2)
	require.Len(t, doc["signed_roots"], 1)
	root := doc["signed_roots"].([]any)[0].(map[string]any)
	require.Equal(t, batch.RootID, root["root_id"])
	require.Equal(t, "application/vnd.manetu.notary.root.v1", root["payload_type"])
	require.Equal(t, batch.RootID, root["payload"].(map[string]any)["root_id"])
	rec := doc["records"].([]any)[0].(map[string]any)
	require.NotNil(t, rec["access_record"])
}

// Inspect decodes without verifying: a tampered bundle still decodes, and is
// still labelled non-authoritative.
func TestInspect_DoesNotVerify(t *testing.T) {
	t.Parallel()
	_, batch := twoRecordBatch(notaryv1.HashAlgorithm_SHA_384)
	b := evidencetest.NewBundle(batch)
	b.Records[0].RecordPb = append(proto.Clone(b).(*notaryv1.VerificationBundle).Records[0].RecordPb, 0x00)
	b.Records[1].LeafHash = bytes.Repeat([]byte{1}, 48)
	code, stdout, _ := runInspect(t, inspectBundleFile(t, b))
	require.Equal(t, 0, code)
	require.Contains(t, stdout, "NON-AUTHORITATIVE")
}

func TestInspect_UsageErrorsExitThree(t *testing.T) {
	t.Parallel()
	code, _, stderr := runInspect(t, filepath.Join(t.TempDir(), "nope.mpeb"))
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "failed to load bundle")

	garbage := writeTempFile(t, t.TempDir(), "g.mpeb", []byte("not a bundle"))
	code, _, stderr = runInspect(t, garbage)
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "Error:")

	code, _, stderr = runInspect(t, garbage, "extra")
	require.Equal(t, 3, code)
	require.Contains(t, stderr, "exactly one bundle file")
}

func TestInspectUsage(t *testing.T) {
	t.Parallel()
	u := InspectUsage()
	require.Contains(t, u, "mpe audit bundle inspect")
	require.Contains(t, u, "non-authoritative")
	require.Contains(t, u, "  3  ")
}
