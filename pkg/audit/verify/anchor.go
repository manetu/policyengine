//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

// AnchorStatus is the outcome of an optional anchor's offline verification.
type AnchorStatus string

// Possible outcomes of verifying an anchor.
const (
	AnchorVerified AnchorStatus = "verified"
	// AnchorConsistent means an anchor ref is self-consistent with the bundle
	// but proves nothing about the anchored object itself. It is what the s3
	// check reports: content_digest is a pure function of the bundle's own
	// signed_root, so anyone can attach a matching ref; no S3 object is
	// contacted. Never reported for immudb.
	AnchorConsistent AnchorStatus = "consistent"
	AnchorFailed     AnchorStatus = "failed"
	AnchorSkipped    AnchorStatus = "skipped"
)
