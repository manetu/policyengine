//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// decodeRootEnvelope decodes a stored root: the serialized SignedEnvelope and,
// best effort, its SignedRoot payload. Nothing is authenticated here, and no
// input makes it fail: bytes that are not a serialized envelope, an envelope
// whose payload is not a root, and a payload that does not decode all yield an
// empty Root, so rootSignatureDetail reports the precise reason as a finding
// and the scan goes on, rather than a damaged or planted object aborting it.
func decodeRootEnvelope(rootID string, envelope []byte) EnumeratedRoot {
	root := &notaryv1.SignedRoot{}
	var env notaryv1.SignedEnvelope
	if proto.Unmarshal(envelope, &env) == nil && env.GetPayloadType() == verify.RootPayloadType {
		var r notaryv1.SignedRoot
		if proto.Unmarshal(env.GetPayload(), &r) == nil {
			root = &r
		}
	}
	return EnumeratedRoot{RootID: rootID, Envelope: envelope, Root: root}
}

// rootSignatureDetail returns a non-empty finding detail when root's envelope
// does not verify under the pinned keys: a bad or missing signature, a key id
// that matches no pinned key, a signature algorithm that disagrees with the key,
// a payload that is not a root, an unsupported format_version or hash_alg, or a
// signed key_id that differs from the envelope's (verifier rules 1 to 5).
// Shared by the in-window scan and the leading-edge and trailing-edge checks.
func rootSignatureDetail(root EnumeratedRoot, kr *verify.Keyring) string {
	ve, err := verify.VerifyEnvelope(kr, root.Envelope, verify.RootPayloadType)
	if err != nil {
		return describeEnvelopeError(err)
	}
	if !proto.Equal(ve.Root, root.Root) {
		return "the decoded root differs from the payload the signature covers"
	}
	return ""
}

// describeEnvelopeError renders a verify.EnvelopeError for a finding.
func describeEnvelopeError(err error) string {
	var ee *verify.EnvelopeError
	if errors.As(err, &ee) {
		return fmt.Sprintf("%s: %s", ee.Kind, ee.Detail)
	}
	return err.Error()
}

// rootBindingDetail checks a signature-verified root against the id it was
// listed under and its own digest sizes: the signed root_id must be the id the
// anchor files it under, and root_hash (and prev_root_hash when there is a
// predecessor) must be exactly the digest length of the signed hash_alg. A hard
// coded length would be wrong for one algorithm or the other.
func rootBindingDetail(root EnumeratedRoot) string {
	r := root.Root
	if r.GetRootId() != root.RootID {
		return fmt.Sprintf("signed root_id %q differs from the id %q the root is listed under", r.GetRootId(), root.RootID)
	}
	n, err := auditcore.DigestLen(r.GetHashAlg())
	if err != nil {
		return err.Error()
	}
	if len(r.GetRootHash()) != n {
		return fmt.Sprintf("root_hash is %d bytes, want %d for %s", len(r.GetRootHash()), n, r.GetHashAlg())
	}
	if r.GetPrevRootId() != "" && len(r.GetPrevRootHash()) != n {
		return fmt.Sprintf("prev_root_hash is %d bytes, want %d for %s", len(r.GetPrevRootHash()), n, r.GetHashAlg())
	}
	return ""
}

// hashAlgMixDetail returns a non-empty detail when cur and prev, adjacent in one
// partition's chain, were signed under different hash algorithms. A chain uses
// one algorithm throughout (verifier rule 6): a root's prev_root_hash is a digest
// under the chain's algorithm, so a switch would let a link be compared across
// algorithms.
func hashAlgMixDetail(cur, prev *notaryv1.SignedRoot) string {
	if cur.GetHashAlg() == prev.GetHashAlg() {
		return ""
	}
	return fmt.Sprintf("hash_alg changes within the chain: this root is %s but its predecessor is %s; mixing hash algorithms in one chain is rejected", cur.GetHashAlg(), prev.GetHashAlg())
}

// tsOrderDetail returns a non-empty detail when cur does not come strictly after
// prev, adjacent in one partition's chain: notary_ts_to must strictly increase
// along the chain (verifier chain rule 3), so an equal or lower value is a
// violation even though the enumeration orders such roots by chain.
func tsOrderDetail(cur, prev *notaryv1.SignedRoot) string {
	if cur.GetNotaryTsTo() > prev.GetNotaryTsTo() {
		return ""
	}
	return fmt.Sprintf("notary_ts_to is not strictly increasing: %d does not exceed its predecessor's %d", cur.GetNotaryTsTo(), prev.GetNotaryTsTo())
}
