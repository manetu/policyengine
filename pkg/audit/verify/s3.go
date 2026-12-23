//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"bytes"
	"fmt"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// S3Result is the outcome of [VerifyS3Anchor].
type S3Result struct {
	Status AnchorStatus
	Detail string
}

// s3ConsistencyOnlyDetail is the failure for a required s3 anchor that binds to
// the bundle's signed root but, being checked offline, cannot be shown to exist.
// See [Options].AcceptS3ConsistencyOnly.
const s3ConsistencyOnlyDetail = "required s3 anchor is only consistency-checked: its content_digest is derived from this bundle's own root and S3 was not contacted, " +
	"so it does not show the object exists (Options.RequireAnchor s3; Options.AcceptS3ConsistencyOnly accepts consistency alone, " +
	"then fetch the object with the command below)"

// ExpectedS3ContentDigest is the digest the S3 anchor of a root commits to:
// digest(alg, serialized signed-root envelope).
func ExpectedS3ContentDigest(alg notaryv1.HashAlgorithm, envelope []byte) ([]byte, error) {
	return auditcore.Digest(alg, envelope)
}

// VerifyS3Anchor checks an S3 anchor's offline binding, none of which the
// anchor itself can choose, since it is unsigned:
//   - its content_digest must equal the digest of this bundle's signed-root
//     envelope under the root's signed hash_alg, which digest_alg must name;
//   - its key must be the one the signed root implies
//     (roots/<partition>/<notary_ts_to>-<root_id>.pb), so the printed fetch
//     command names the object the root is stored under;
//   - its version_id must be present, because a reader must fetch that exact
//     version;
//   - its bucket must equal expectedBucket when that is set. The signed root
//     does not name a bucket, so without a pin the detail says it is unpinned.
//
// S3 is not contacted, so the passing status is [AnchorConsistent]: object
// existence is not shown. anchor is nil when the bundle carries none.
func VerifyS3Anchor(anchor *notaryv1.S3Anchor, required bool, root *VerifiedEnvelope, expectedBucket string) S3Result {
	if anchor == nil {
		if required {
			return S3Result{AnchorFailed, "required s3 anchor is absent from bundle (Options.RequireAnchor s3)"}
		}
		return S3Result{AnchorSkipped, "no s3 anchor in bundle"}
	}
	if len(anchor.GetContentDigest()) == 0 {
		if required {
			return S3Result{AnchorFailed, "required s3 anchor present but content_digest is missing (Options.RequireAnchor s3); cannot validate"}
		}
		return S3Result{AnchorSkipped, "s3 anchor present but content_digest is missing; binding cannot be checked"}
	}
	if root == nil {
		return S3Result{AnchorFailed, "cannot verify s3 anchor binding: the bundle has no signed root for it"}
	}
	if anchor.GetDigestAlg() != root.Root.GetHashAlg() {
		return S3Result{AnchorFailed, fmt.Sprintf("s3 anchor digest_alg %s differs from the signed root's hash_alg %s", anchor.GetDigestAlg(), root.Root.GetHashAlg())}
	}
	expected, err := ExpectedS3ContentDigest(anchor.GetDigestAlg(), root.Raw)
	if err != nil {
		return S3Result{AnchorFailed, fmt.Sprintf("cannot verify s3 anchor binding: %v", err)}
	}
	if !bytes.Equal(expected, anchor.GetContentDigest()) {
		return S3Result{AnchorFailed, "s3 object content_digest does not match this bundle's signed root (anchor may belong to a different bundle)"}
	}
	if want := auditcore.S3RootKey(root.Root.GetPartition(), root.Root.GetNotaryTsTo(), root.Root.GetRootId()); anchor.GetKey() != want {
		return S3Result{AnchorFailed, fmt.Sprintf("s3 anchor key %q is not the key its signed root implies (%q)", clip(anchor.GetKey()), want)}
	}
	if anchor.GetVersionId() == "" {
		return S3Result{AnchorFailed, "s3 anchor has no version_id, so the exact object version cannot be fetched"}
	}
	pin := "bucket not pinned"
	if expectedBucket != "" {
		if anchor.GetBucket() != expectedBucket {
			return S3Result{AnchorFailed, fmt.Sprintf("s3 anchor bucket %q is not the expected bucket %q", clip(anchor.GetBucket()), expectedBucket)}
		}
		pin = "bucket matches the pinned bucket"
	}
	return S3Result{AnchorConsistent, "s3 anchor is consistent with this bundle's signed root: content_digest, key and version_id; " + pin + " (S3 not contacted; object existence not shown)"}
}
