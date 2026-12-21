//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// ParsePublicKey parses a PEM-encoded SubjectPublicKeyInfo block into an
// ML-DSA-87 or ECDSA P-256 public key. Notary keys must be ML-DSA-87 (NewKeyring
// rejects anything else); ECDSA P-256 is accepted here only because immudb
// signs its own state with it. No other key type (Ed25519, RSA, ML-DSA-44/65,
// other curves) is accepted.
func ParsePublicKey(pemStr string) (interface{}, error) {
	block, rest := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("verify: no PEM block found in public key input")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("verify: public key input contains more than one PEM block")
	}
	return parsePublicKeyBlock(block)
}

// ParsePublicKeys parses a keyring: one or more concatenated PEM-encoded
// SubjectPublicKeyInfo blocks, the form the notary publishes its current and
// retired keys in. Every block must be a key [ParsePublicKey] accepts, and
// nothing but whitespace may follow the last block, so a truncated or damaged
// file is an error and never a shorter keyring. Pin the result with
// [NewKeyring], which also rejects anything but ML-DSA-87.
func ParsePublicKeys(pemStr string) ([]interface{}, error) {
	var keys []interface{}
	rest := []byte(pemStr)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		k, err := parsePublicKeyBlock(block)
		if err != nil {
			return nil, fmt.Errorf("key %d of the keyring: %w", len(keys)+1, err)
		}
		keys = append(keys, k)
		rest = next
	}
	if len(keys) == 0 {
		return nil, errors.New("verify: no PEM block found in public key input")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("verify: unexpected data after key %d of the keyring (not a PEM block)", len(keys))
	}
	return keys, nil
}

// parsePublicKeyBlock parses one PEM block into a supported public key.
func parsePublicKeyBlock(block *pem.Block) (interface{}, error) {
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("verify: unexpected PEM block type %q, want \"PUBLIC KEY\"", block.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("verify: failed to parse public key: %w", err)
	}
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		if k.Parameters() != mldsa.MLDSA87() {
			return nil, fmt.Errorf("verify: unsupported ML-DSA parameter set %s, only ML-DSA-87 is supported", k.Parameters())
		}
		return pub, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("verify: unsupported ECDSA curve %s, only P-256 is supported", k.Curve.Params().Name)
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("verify: unsupported public key type %T: only ML-DSA-87 (notary) and ECDSA P-256 (immudb state) keys are supported", pub)
	}
}

// VerifySignature verifies sig over data with pubKey (ML-DSA-87 with an empty
// context, or ECDSA P-256 over SHA-256 for immudb state signatures). It never
// panics.
func VerifySignature(pubKey interface{}, data, sig []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	switch k := pubKey.(type) {
	case *mldsa.PublicKey:
		if k == nil || k.Parameters() != mldsa.MLDSA87() {
			return false
		}
		return mldsa.Verify(k, data, sig, nil) == nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil || k.Curve != elliptic.P256() {
			return false
		}
		digest := sha256.Sum256(data)
		return ecdsa.VerifyASN1(k, digest[:], sig)
	default:
		return false
	}
}

// KeyID derives the key id of pub: the first 16 hex characters of the SHA-384
// of its DER SubjectPublicKeyInfo. Verifiers always derive it from the pinned
// key; it is never read from data.
func KeyID(pub interface{}) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("verify: cannot derive key id: %w", err)
	}
	sum, err := auditcore.Digest(notaryv1.HashAlgorithm_SHA_384, der)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum)[:16], nil
}

// pinnedKey is one pinned notary key. alg is fixed by the key type (only
// ML-DSA-87 is accepted), never taken from the evidence (verifier rule 2).
type pinnedKey struct {
	alg notaryv1.SignatureAlgorithm
	pub *mldsa.PublicKey
	der []byte
}

// Keyring is a set of pinned notary public keys indexed by the key id derived
// from each key. Build it with NewKeyring.
type Keyring struct {
	keysByID map[string]pinnedKey
}

// NewKeyring pins the given notary keys. Only ML-DSA-87 keys are accepted. A
// key id that two different keys derive is ambiguous and is rejected.
func NewKeyring(pubKeys ...interface{}) (*Keyring, error) {
	if len(pubKeys) == 0 {
		return nil, errors.New("verify: keyring needs at least one public key")
	}
	kr := &Keyring{keysByID: make(map[string]pinnedKey, len(pubKeys))}
	for _, k := range pubKeys {
		pub, ok := k.(*mldsa.PublicKey)
		if !ok || pub == nil {
			return nil, fmt.Errorf("verify: unsupported notary key type %T: only ML-DSA-87 notary keys are supported", k)
		}
		if pub.Parameters() != mldsa.MLDSA87() {
			return nil, errors.New("verify: unsupported ML-DSA parameter set: only ML-DSA-87 notary keys are supported (not ML-DSA-44 or ML-DSA-65)")
		}
		id, err := KeyID(pub)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("verify: cannot encode key: %w", err)
		}
		if prev, dup := kr.keysByID[id]; dup {
			if !bytes.Equal(prev.der, der) {
				return nil, fmt.Errorf("verify: keyring key id %s is ambiguous: two different public keys derive it", id)
			}
			continue // the same key pinned twice is harmless
		}
		kr.keysByID[id] = pinnedKey{alg: notaryv1.SignatureAlgorithm_ML_DSA_87, pub: pub, der: der}
	}
	return kr, nil
}

// IDs returns the pinned key ids, sorted. A nil Keyring has none.
func (kr *Keyring) IDs() []string {
	if kr == nil {
		return []string{}
	}
	ids := make([]string, 0, len(kr.keysByID))
	for id := range kr.keysByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (kr *Keyring) lookup(keyID string) (pinnedKey, bool) {
	if kr == nil || strings.TrimSpace(keyID) == "" {
		return pinnedKey{}, false
	}
	k, ok := kr.keysByID[keyID]
	return k, ok
}

func unpinnedKeyDetail(kr *Keyring, keyID string) string {
	shown := "<missing>"
	if strings.TrimSpace(keyID) != "" {
		shown = fmt.Sprintf("%q", clip(keyID))
	}
	return fmt.Sprintf("signed under key_id %s, which matches no pinned public key (pinned: %s)", shown, strings.Join(kr.IDs(), ", "))
}
