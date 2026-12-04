//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// SupportedHashAlg reports whether alg is a hash algorithm a verifier accepts.
// HASH_ALGORITHM_UNSPECIFIED (and any unknown value) is never supported.
func SupportedHashAlg(alg notaryv1.HashAlgorithm) bool {
	switch alg {
	case notaryv1.HashAlgorithm_SHA_384, notaryv1.HashAlgorithm_SHA_256:
		return true
	default:
		return false
	}
}

// DigestLen is the digest length in bytes of alg, or an error for an
// unsupported (including UNSPECIFIED) algorithm.
func DigestLen(alg notaryv1.HashAlgorithm) (int, error) {
	switch alg {
	case notaryv1.HashAlgorithm_SHA_384:
		return sha512.Size384, nil
	case notaryv1.HashAlgorithm_SHA_256:
		return sha256.Size, nil
	default:
		return 0, fmt.Errorf("auditcore: unsupported hash algorithm %s", alg)
	}
}

// Digest hashes data with alg. It is the single hash facade of the verifier.
func Digest(alg notaryv1.HashAlgorithm, data []byte) ([]byte, error) {
	switch alg {
	case notaryv1.HashAlgorithm_SHA_384:
		h := sha512.Sum384(data)
		return h[:], nil
	case notaryv1.HashAlgorithm_SHA_256:
		h := sha256.Sum256(data)
		return h[:], nil
	default:
		return nil, fmt.Errorf("auditcore: unsupported hash algorithm %s", alg)
	}
}

// mustDigest is for internal callers that have already validated alg.
func mustDigest(alg notaryv1.HashAlgorithm, data []byte) []byte {
	d, err := Digest(alg, data)
	if err != nil {
		panic(err)
	}
	return d
}
