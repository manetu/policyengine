//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
)

// ConcatBytes concatenates byte slices into a single new slice. Domain
// separation is the caller's responsibility: prefix a type discriminator before
// calling it, to prevent second-preimage collisions across hash domains.
func ConcatBytes(bs ...[]byte) []byte {
	n := 0
	for _, b := range bs {
		n += len(b)
	}
	out := make([]byte, 0, n)
	for _, b := range bs {
		out = append(out, b...)
	}
	return out
}

// LongToBEBytes encodes n as 8 big-endian bytes -- the raw two's-complement
// bit pattern (a signed 64-bit integer, as the immudb and positioned-leaf
// layouts use). The conversion is a lossless reinterpretation of the bit
// pattern, never a range check, so it does not itself enforce non-negativity.
// Callers that feed in externally controlled values -- e.g. immudb's
// tx_id/tx_bl_tx_id, read straight from the bundle -- are responsible for
// rejecting negative input first.
func LongToBEBytes(n int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(n)) // #nosec G115 -- lossless bit-pattern reinterpretation, not a range-narrowing conversion
	return b
}

// IntToBEBytes encodes n as 4 big-endian bytes. n must be in [0, 0xFFFFFFFF].
func IntToBEBytes(n int64) ([]byte, error) {
	if n < 0 || n > 0xFFFFFFFF {
		return nil, fmt.Errorf("auditcore: int->be-bytes: value out of uint32 range: %d", n)
	}
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(n))
	return b, nil
}

// ShortToBEBytes encodes n as 2 big-endian bytes. n must be in [0, 0xFFFF].
func ShortToBEBytes(n int64) ([]byte, error) {
	if n < 0 || n > 0xFFFF {
		return nil, fmt.Errorf("auditcore: short->be-bytes: value out of uint16 range: %d", n)
	}
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, uint16(n))
	return b, nil
}

// B64URLEncode encodes b as base64url with no padding, the encoding of a
// root_id and of the digests carried in JSON.
func B64URLEncode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// B64URLDecode is the inverse of B64URLEncode.
func B64URLDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}
