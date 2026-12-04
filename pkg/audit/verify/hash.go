//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Digest hashes data with alg (SHA_384 or SHA_256). It fails for
// HASH_ALGORITHM_UNSPECIFIED and any unknown value, which are never accepted.
func Digest(alg notaryv1.HashAlgorithm, data []byte) ([]byte, error) {
	return auditcore.Digest(alg, data)
}

// DigestLen is the digest length in bytes of alg.
func DigestLen(alg notaryv1.HashAlgorithm) (int, error) {
	return auditcore.DigestLen(alg)
}
