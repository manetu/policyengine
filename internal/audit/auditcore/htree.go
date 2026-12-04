//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import "crypto/sha256"

// ImmudbHTreeLeaf computes immudb's HTree leaf hash for the plain KV entry
// (key = 0x00 || rootID, value = valueBytes, no metadata):
//
//	sha256(0x00 || sha256(uint16(0) || uint16(kLen) || key ||
//	                       sha256(0x00 || value)))
//
// It is the single implementation shared by the offline verifier
// (pkg/audit/verify) and the online completeness scan (internal/audit/scan),
// so the two cannot drift.
func ImmudbHTreeLeaf(rootID, valueBytes []byte) ([]byte, error) {
	valueHash := sha256.Sum256(ConcatBytes([]byte{0x00}, valueBytes))
	key := ConcatBytes([]byte{0x00}, rootID)
	mdLenBytes, err := ShortToBEBytes(0)
	if err != nil {
		return nil, err
	}
	kLenBytes, err := ShortToBEBytes(int64(len(key)))
	if err != nil {
		return nil, err
	}
	inner := sha256.Sum256(ConcatBytes(mdLenBytes, kLenBytes, key, valueHash[:]))
	h := sha256.Sum256(ConcatBytes([]byte{0x00}, inner[:]))
	return h[:], nil
}
