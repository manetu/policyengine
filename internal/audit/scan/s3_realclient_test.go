//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The AWS SDK checks the body against the server's checksum header while it is
// read and reports a mismatch as a read error. Through a real client that must
// still surface as a failed anchor proof (a finding), not an aborted scan; the
// in-memory fake used elsewhere bypasses the SDK and cannot show this.
func TestS3RealClientChecksumMismatchIsAFailedProof(t *testing.T) {
	root := s3Root(t, "root-a", 100, map[string]interface{}{"mode": "retain-all"})
	wrong := sha256.Sum256([]byte("not the object's bytes"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(wrong[:]))
		w.Header().Set("x-amz-version-id", "v1")
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(root.Envelope)
	}))
	defer srv.Close()

	client, err := NewS3Client(S3Config{
		Bucket: "test", Endpoint: srv.URL, AccessKeyID: "test-access-key", SecretAccessKey: "test-secret-key-of-ample-length-0123",
		PathStyleAccess: true, AllowInsecure: true,
	})
	require.NoError(t, err)

	result, err := client.VerifyAnchorProof(context.Background(), root, nil)
	require.NoError(t, err, "a checksum mismatch is evidence against the anchor, not an infrastructure error")
	assert.False(t, result.OK)
	assert.Contains(t, result.Detail, "checksum")
}
