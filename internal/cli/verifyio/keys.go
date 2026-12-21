//
//  Copyright © Manetu Inc. All rights reserved.
//

package verifyio

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"fmt"
	"io"
	"os"

	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
)

// MaxKeyFileBytes bounds how much is read from a public key file; a PEM key is
// a few kilobytes. A var so tests can shrink it.
var MaxKeyFileBytes int64 = 1 << 20

// StdinKey is the --public-key value that reads the notary keyring from
// standard input, so a published keyring can be piped straight in. It cannot be
// combined with a bundle that is also read from standard input.
const StdinKey = "-"

// StdinKeySource is where StdinKey reads the keyring from. Nil means the
// process's standard input; tests set it to avoid touching os.Stdin.
var StdinKeySource io.Reader

// readKeyData reads r through a bounded reader, so an oversized or unbounded
// source (a FIFO, say) is rejected without first being read whole.
func readKeyData(r io.Reader) ([]byte, error) {
	// One byte past the cap, so an oversized file is detected rather than
	// silently truncated into something that might still parse.
	data, err := io.ReadAll(io.LimitReader(r, MaxKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxKeyFileBytes {
		return nil, fmt.Errorf("key file exceeds %d byte limit", MaxKeyFileBytes)
	}
	return data, nil
}

// readKeyFile reads path through a bounded reader.
func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- CLI tool intentionally reads user-provided paths
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only fd; nothing to react to on close failure
	return readKeyData(f)
}

func loadKeyFile(path string) (interface{}, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Sanitize(path), err)
	}
	k, err := auditverify.ParsePublicKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Sanitize(path), err)
	}
	return k, nil
}

// keyKind names a parsed public key's type for an error message.
func keyKind(k interface{}) string {
	switch k.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA P-256"
	case *mldsa.PublicKey:
		return "ML-DSA"
	default:
		return fmt.Sprintf("%T", k)
	}
}

// LoadNotaryKeys reads the pinned notary public keys. Each path is a PEM file
// holding one key or a whole keyring (several concatenated PEM blocks, the form
// the notary publishes its current and retired keys in), or StdinKey for the same
// on standard input. Every key must be ML-DSA-87; an error names the source and
// what was wrong with it.
func LoadNotaryKeys(paths []string) ([]interface{}, error) {
	keys := make([]interface{}, 0, len(paths))
	stdinUsed := false
	for _, path := range paths {
		var data []byte
		var err error
		name := Sanitize(path)
		if path == StdinKey {
			if stdinUsed {
				return nil, fmt.Errorf("%s: standard input can supply the keyring only once", name)
			}
			stdinUsed = true
			name = "standard input"
			src := StdinKeySource
			if src == nil {
				src = os.Stdin
			}
			data, err = readKeyData(src)
		} else {
			data, err = readKeyFile(path)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		parsed, err := auditverify.ParsePublicKeys(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, k := range parsed {
			if _, ok := k.(*mldsa.PublicKey); !ok {
				return nil, fmt.Errorf("%s: notary keys must be ML-DSA-87; a %s key is not accepted (--immudb-public-key is the flag for an immudb ECDSA key)", name, keyKind(k))
			}
		}
		keys = append(keys, parsed...)
	}
	return keys, nil
}

// LoadImmudbKey reads the immudb server's state-signing public key, which must
// be ECDSA P-256. An error names the file and what was wrong with it.
func LoadImmudbKey(path string) (*ecdsa.PublicKey, error) {
	k, err := loadKeyFile(path)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: the immudb state key must be ECDSA P-256; a %s key is not accepted (the notary key goes in --public-key or --notary-public-key)", Sanitize(path), keyKind(k))
	}
	return pub, nil
}
