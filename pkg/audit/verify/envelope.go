//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Signed-envelope constants. The signed bytes of an envelope are its PAE, not
// the payload itself (see [PAE]).
const (
	// PAEDomain is the domain-separation tag at the start of every PAE.
	PAEDomain = "MANETU-NOTARY-v1"
	// RootPayloadType is the payload_type of an envelope carrying a SignedRoot.
	RootPayloadType = "application/vnd.manetu.notary.root.v1"
	// HeadPayloadType is the payload_type of an envelope carrying a SignedHead.
	HeadPayloadType = "application/vnd.manetu.notary.head.v1"
	// FormatVersion is the only SignedRoot/SignedHead format_version this
	// verifier accepts.
	//
	// Version 2 binds each record's id into its Merkle leaf (see
	// PositionedLeafHash). Version 1 evidence has a different leaf preimage and
	// cannot be verified against it, so it is refused by name rather than
	// reported as a Merkle mismatch.
	FormatVersion = 2
)

// PAE returns the exact bytes that are signed for an envelope:
//
//	"MANETU-NOTARY-v1" || u64be(len payload_type) || payload_type
//	                   || u64be(len payload)      || payload
//
// It binds the payload type, so a root can never be replayed as a head.
func PAE(payloadType string, payload []byte) []byte {
	return auditcore.ConcatBytes(
		[]byte(PAEDomain),
		auditcore.LongToBEBytes(int64(len(payloadType))),
		[]byte(payloadType),
		auditcore.LongToBEBytes(int64(len(payload))),
		payload,
	)
}

// FailureKind names why an envelope was rejected.
type FailureKind string

// Envelope failure kinds (the names used in the specification's failure table).
const (
	FailMalformed            FailureKind = "malformed"
	FailUnknownPayloadType   FailureKind = "unknown-payload-type"
	FailSignatureCount       FailureKind = "signature-count"
	FailUnspecifiedEnum      FailureKind = "unspecified-enum"
	FailUnpinnedKeyID        FailureKind = "unpinned-key-id"
	FailAlgMismatch          FailureKind = "alg-mismatch"
	FailBadSignature         FailureKind = "bad-signature"
	FailKeyIDMismatch        FailureKind = "key-id-mismatch"
	FailUnknownFormatVersion FailureKind = "unknown-format-version"
	FailUnsupportedHashAlg   FailureKind = "unsupported-hash-alg"
)

// EnvelopeError is the failure of [VerifyEnvelope].
type EnvelopeError struct {
	Kind   FailureKind
	Detail string
	// KeyID is the signature's key_id, clipped for display, when Kind is
	// FailUnpinnedKeyID and the signature named one. It is empty when the
	// signature carried no key_id, which is a malformed envelope and not a key
	// the auditor could go and pin.
	KeyID string
}

func (e *EnvelopeError) Error() string { return "verify: envelope " + string(e.Kind) + ": " + e.Detail }

func envFail(kind FailureKind, format string, args ...interface{}) *EnvelopeError {
	return &EnvelopeError{Kind: kind, Detail: fmt.Sprintf(format, args...)}
}

// VerifiedEnvelope is an envelope whose signature and payload checks all
// passed. Exactly one of Root and Head is set, according to PayloadType.
type VerifiedEnvelope struct {
	// Raw is the serialized SignedEnvelope exactly as it was supplied. It is
	// what anchors store and commit to.
	Raw         []byte
	PayloadType string
	// Payload is the signed payload, verbatim.
	Payload []byte
	KeyID   string
	Root    *notaryv1.SignedRoot
	Head    *notaryv1.SignedHead
}

// HashAlg is the signed hash_alg of the root or head.
func (v *VerifiedEnvelope) HashAlg() notaryv1.HashAlgorithm {
	switch {
	case v.Root != nil:
		return v.Root.GetHashAlg()
	case v.Head != nil:
		return v.Head.GetHashAlg()
	}
	return notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED
}

// VerifyEnvelope verifies a serialized SignedEnvelope against the pinned keys
// (verifier rules 1 to 5):
//
//  1. the key is selected by the signature's key_id;
//  2. the algorithm comes from the pinned key, never from data;
//  3. the signature's alg must agree with the key type;
//  4. the payload's signed key_id must equal the envelope key_id;
//  5. an unknown format_version, or any *_UNSPECIFIED / unsupported enum, is
//     rejected.
//
// The payload is decoded only after its signature verified. allowed optionally
// restricts the accepted payload types (a root-only caller rejects a head). The
// returned error is always an *[EnvelopeError].
func VerifyEnvelope(kr *Keyring, envelope []byte, allowed ...string) (*VerifiedEnvelope, error) {
	var env notaryv1.SignedEnvelope
	if err := proto.Unmarshal(envelope, &env); err != nil {
		return nil, envFail(FailMalformed, "envelope does not decode")
	}
	pt := env.GetPayloadType()
	if pt != RootPayloadType && pt != HeadPayloadType {
		return nil, envFail(FailUnknownPayloadType, "payload_type %q is not a root or head", clip(pt))
	}
	if len(allowed) > 0 && !contains(allowed, pt) {
		return nil, envFail(FailUnknownPayloadType, "payload_type %q is not accepted here", clip(pt))
	}
	if n := len(env.GetSignatures()); n != 1 {
		return nil, envFail(FailSignatureCount, "expected exactly one signature, got %d", n)
	}
	sig := env.GetSignatures()[0]
	if _, known := notaryv1.SignatureAlgorithm_name[int32(sig.GetAlg())]; !known ||
		sig.GetAlg() == notaryv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED {
		return nil, envFail(FailUnspecifiedEnum, "signature alg %d is unspecified or unknown", int32(sig.GetAlg()))
	}
	key, ok := kr.lookup(sig.GetKeyId())
	if !ok {
		ee := envFail(FailUnpinnedKeyID, "%s", unpinnedKeyDetail(kr, sig.GetKeyId()))
		if strings.TrimSpace(sig.GetKeyId()) != "" {
			ee.KeyID = clip(sig.GetKeyId())
		}
		return nil, ee
	}
	if sig.GetAlg() != key.alg {
		return nil, envFail(FailAlgMismatch, "signature alg %s disagrees with the key type %s", sig.GetAlg(), key.alg)
	}
	if !VerifySignature(key.pub, PAE(pt, env.GetPayload()), sig.GetSig()) {
		return nil, envFail(FailBadSignature, "signature does not verify")
	}

	out := &VerifiedEnvelope{
		Raw:         append([]byte(nil), envelope...),
		PayloadType: pt,
		Payload:     env.GetPayload(),
		KeyID:       sig.GetKeyId(),
	}
	var (
		formatVersion uint32
		hashAlg       notaryv1.HashAlgorithm
		payloadKeyID  string
	)
	if pt == RootPayloadType {
		var r notaryv1.SignedRoot
		if err := proto.Unmarshal(env.GetPayload(), &r); err != nil {
			return nil, envFail(FailMalformed, "payload does not decode")
		}
		out.Root = &r
		formatVersion, hashAlg, payloadKeyID = r.GetFormatVersion(), r.GetHashAlg(), r.GetKeyId()
	} else {
		var h notaryv1.SignedHead
		if err := proto.Unmarshal(env.GetPayload(), &h); err != nil {
			return nil, envFail(FailMalformed, "payload does not decode")
		}
		out.Head = &h
		formatVersion, hashAlg, payloadKeyID = h.GetFormatVersion(), h.GetHashAlg(), h.GetKeyId()
	}
	switch {
	case formatVersion != FormatVersion:
		if formatVersion == 1 {
			return nil, envFail(FailUnknownFormatVersion, "format_version 1 is not supported: it predates the record-id binding in the Merkle leaf (this verifier requires format_version %d); verify it with an mpe release before that change", FormatVersion)
		}
		return nil, envFail(FailUnknownFormatVersion, "format_version %d is not supported (this verifier requires format_version %d)", formatVersion, FormatVersion)
	case !auditcore.SupportedHashAlg(hashAlg):
		return nil, envFail(FailUnsupportedHashAlg, "hash_alg %s is not a supported hash algorithm", hashAlg)
	case payloadKeyID != sig.GetKeyId():
		return nil, envFail(FailKeyIDMismatch, "payload key_id differs from the envelope signature key_id")
	}
	return out, nil
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
