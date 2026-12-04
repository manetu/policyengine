//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// BundleType is the required VerificationBundle.type discriminator. A message
// with any other type is rejected before any cryptographic work, so feeding the
// verifier the wrong kind of file fails with a clear message.
const BundleType = "manetu-audit-verification-bundle"

// SupportedSchemaMajor is the schema_major this verifier accepts. A greater
// schema_minor is accepted: minor versions are additive, and protobuf tolerates
// unknown fields.
const SupportedSchemaMajor = 1

// MaxBundleBytes bounds the size of a bundle that DecodeBundle will parse.
const MaxBundleBytes = 1 << 30

// DecodeBundle parses a serialized VerificationBundle (.mpeb) and applies the
// unsigned fail-fast gate: the type discriminator and schema_major. The gate is
// never evidence; every claim in the bundle is verified by [VerifyBundle].
func DecodeBundle(data []byte) (*notaryv1.VerificationBundle, error) {
	if len(data) == 0 {
		return nil, errors.New("verify: empty bundle")
	}
	if len(data) > MaxBundleBytes {
		return nil, fmt.Errorf("verify: bundle is %d bytes, limit %d", len(data), MaxBundleBytes)
	}
	var b notaryv1.VerificationBundle
	if err := proto.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("verify: not a Manetu verification bundle: %w", err)
	}
	if err := CheckBundleGate(&b); err != nil {
		return nil, err
	}
	return &b, nil
}

// CheckBundleGate applies the type and schema_major checks to a decoded bundle.
func CheckBundleGate(b *notaryv1.VerificationBundle) error {
	if b.GetType() != BundleType {
		return fmt.Errorf("verify: unrecognized bundle type %q; not a Manetu verification bundle", b.GetType())
	}
	if b.GetSchemaMajor() != SupportedSchemaMajor {
		return fmt.Errorf("verify: unsupported schema_major %d; this verifier supports %d.x", b.GetSchemaMajor(), SupportedSchemaMajor)
	}
	return nil
}
