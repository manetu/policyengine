//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"fmt"
	"math"
	"time"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

const immudbNodePrefix = byte(0x01)

// maxImmudbProofSteps is a cheap upper bound on an inclusion proof's length,
// checked before any hashing. The binding limit is tighter: tx_nentries is a
// uint32, so the exact-depth check accepts at most 32 siblings.
const maxImmudbProofSteps = 64

// immudbHTreeDepth is the number of siblings in the audit path of leaf 0 in an
// HTree of n >= 1 leaves: each level halves the width, rounding up, until one
// node (the root) remains. It is ceil(log2(n)).
func immudbHTreeDepth(n int64) int {
	depth := 0
	for w := n; w > 1; w = w - w/2 {
		depth++
	}
	return depth
}

// verifyImmudbInclusion verifies an immudb HTree (entries-hash-tree)
// inclusion proof. entryHash is the 32-byte HTree leaf digest immudb
// computes for the anchored key/value pair (see expectedImmudbEntryHash);
// inclusionProof is the bottom-up
// sibling audit path (raw 32-byte digests); nentries is the total
// entry count in the transaction (an empty proof is only valid when
// nentries == 1 -- the leaf IS the root); eH is the expected 32-byte
// entries-hash root (the anchor's tx_eh, which is unsigned: it is bound to the
// signed state only through the ALH, check 3).
//
// The notary writes each root as the only entry of its transaction, so the root
// is always entry 0 of its HTree and every proof element is the right sibling
// at that level (spec "immudb anchor", check 2): the walk is
// cur = sha256(immudbNodePrefix || cur || sib) for each sib in the audit
// path -- immudb's internal-node hash always prepends this domain-separator
// byte (embedded/htree.VerifyInclusion). The proof must have exactly
// ceil(log2(nentries)) siblings, at most 64, each 32 bytes.
//
// WARNING: this is correct ONLY for a leaf at index 0. The fold always treats
// each sibling as the right-hand node, so a proof for any other index would
// be mis-verified. Do not reuse this for other indices.
func verifyImmudbInclusion(entryHash []byte, inclusionProof [][]byte, nentries int64, eH []byte) bool {
	// The audit path of leaf 0 in a tree of nentries leaves has exactly
	// immudbHTreeDepth(nentries) siblings, each a 32-byte digest. Requiring the exact
	// depth (and bounding it) rejects padded, truncated and oversized paths
	// instead of only failing the final hash comparison.
	if nentries < 1 || len(inclusionProof) > maxImmudbProofSteps || len(inclusionProof) != immudbHTreeDepth(nentries) {
		return false
	}
	if len(inclusionProof) == 0 {
		// Depth 0 is a single-entry tree: the leaf IS the root.
		return bytes.Equal(entryHash, eH)
	}
	cur := entryHash
	for _, sib := range inclusionProof {
		if len(sib) != sha256.Size {
			return false
		}
		h := sha256.Sum256(auditcore.ConcatBytes([]byte{immudbNodePrefix}, cur, sib))
		cur = h[:]
	}
	return bytes.Equal(cur, eH)
}

// buildImmudbStatePayload constructs the bytes over which immudb's server
// signs the ImmutableState: [4-byte BE uint32 len(db)] [db bytes]
// [8-byte BE uint64 tx-id] [tx-hash bytes].
func buildImmudbStatePayload(db string, txID int64, txHash []byte) ([]byte, error) {
	if txID < 0 {
		return nil, fmt.Errorf("verify: immudb tx_id must be non-negative: %d", txID)
	}
	dbBytes := []byte(db)
	lenBytes, err := auditcore.IntToBEBytes(int64(len(dbBytes)))
	if err != nil {
		return nil, err
	}
	return auditcore.ConcatBytes(lenBytes, dbBytes, auditcore.LongToBEBytes(txID), txHash), nil
}

// ImmudbALHFields are the transaction header fields captured alongside an
// immudb inclusion proof, needed to recompute the signed ALH -- see
// ComputeImmudbALH. TS is the transaction time in Unix seconds; Version is the
// header version (0 or 1); PrevALH, EH and BlRoot are 32-byte digests. Metadata
// may be nil (no metadata, or header version 0 which has no metadata field).
type ImmudbALHFields struct {
	TxID     int64
	PrevALH  []byte
	TS       int64
	Version  int64
	Nentries int64
	EH       []byte
	BlTxID   int64
	BlRoot   []byte
	Metadata []byte
}

// immudbInnerHash computes immudb's TxHeader.innerHash:
//
//	innerHash = sha256(ts(8BE) || version(2BE) ||
//	                    <v0: nentries(2BE) | v1: mdLen(2BE) || metadata || nentries(4BE)> ||
//	                    eH(32) || blTxID(8BE) || blRoot(32))
func immudbInnerHash(f ImmudbALHFields) ([]byte, error) {
	if f.Version != 0 && f.Version != 1 {
		return nil, fmt.Errorf("unsupported immudb tx header version %d (want 0 or 1)", f.Version)
	}
	if len(f.EH) != sha256.Size || len(f.BlRoot) != sha256.Size {
		return nil, fmt.Errorf("immudb tx header eH/blRoot must be %d bytes (got %d, %d)", sha256.Size, len(f.EH), len(f.BlRoot))
	}
	md := f.Metadata
	if md == nil {
		md = []byte{}
	}
	versionBytes, err := auditcore.ShortToBEBytes(f.Version)
	if err != nil {
		return nil, err
	}
	var mid []byte
	if f.Version == 0 {
		mid, err = auditcore.ShortToBEBytes(f.Nentries)
		if err != nil {
			return nil, err
		}
	} else {
		mdLen, err2 := auditcore.ShortToBEBytes(int64(len(md)))
		if err2 != nil {
			return nil, err2
		}
		nentriesBytes, err3 := auditcore.IntToBEBytes(f.Nentries)
		if err3 != nil {
			return nil, err3
		}
		mid = auditcore.ConcatBytes(mdLen, md, nentriesBytes)
	}
	return auditcore.ConcatBytes(auditcore.LongToBEBytes(f.TS), versionBytes, mid, f.EH, auditcore.LongToBEBytes(f.BlTxID), f.BlRoot), nil
}

// ComputeImmudbALH recomputes immudb's TxHeader.Alh (Accumulator Linear
// Hash) from the transaction header fields captured alongside the
// inclusion proof:
//
//	Alh = sha256(txID(8BE) || prevAlh(32) || innerHash(32))
//
// This is the exact value the immudb server signs as tx_hash. Recomputing
// and comparing it against the signed tx_hash proves that tx_hash commits
// to this transaction's entries hash (tx_eh), closing the gap where a fabricated
// inclusion proof could be paired with a genuine but unrelated signed
// state.
func ComputeImmudbALH(f ImmudbALHFields) ([]byte, error) {
	if f.TxID < 0 {
		return nil, fmt.Errorf("verify: immudb tx_id must be non-negative: %d", f.TxID)
	}
	if f.BlTxID < 0 {
		return nil, fmt.Errorf("verify: immudb tx_bl_tx_id must be non-negative: %d", f.BlTxID)
	}
	if len(f.PrevALH) != sha256.Size {
		return nil, fmt.Errorf("verify: immudb tx_prev_alh must be %d bytes (got %d)", sha256.Size, len(f.PrevALH))
	}
	inner, err := immudbInnerHash(f)
	if err != nil {
		return nil, err
	}
	innerHash := sha256.Sum256(inner)
	h := sha256.Sum256(auditcore.ConcatBytes(auditcore.LongToBEBytes(f.TxID), f.PrevALH, innerHash[:]))
	return h[:], nil
}

// verifyImmudbALHBinding recomputes the transaction's accumulated linear hash
// from the anchor's header fields and requires it to equal the signed tx_hash,
// so the signed state commits to this transaction's entries hash (tx_eh).
func verifyImmudbALHBinding(a *notaryv1.ImmudbAnchor) bool {
	if !fitsInt64(a.GetTxId(), a.GetTxBlTxId()) {
		return false
	}
	alh, err := ComputeImmudbALH(ImmudbALHFields{
		TxID:    int64(a.GetTxId()), // #nosec G115 -- fitsInt64 checked above
		PrevALH: a.GetTxPrevAlh(), TS: a.GetTxTs(), Version: int64(a.GetTxVersion()),
		Nentries: int64(a.GetTxNentries()), EH: a.GetTxEh(), BlTxID: int64(a.GetTxBlTxId()), // #nosec G115 -- fitsInt64 checked above
		BlRoot: a.GetTxBlRoot(),
	})
	if err != nil {
		return false
	}
	return bytes.Equal(alh, a.GetTxHash())
}

// expectedImmudbEntryHash is the HTree leaf digest immudb computes for the
// anchored root: key = root_id, value = the serialized SignedEnvelope, verbatim.
func expectedImmudbEntryHash(rootID string, envelope []byte) ([]byte, error) {
	return auditcore.ImmudbHTreeLeaf([]byte(rootID), envelope)
}

func verifyImmudbEntryHash(entryHash []byte, rootID string, envelope []byte) bool {
	expected, err := expectedImmudbEntryHash(rootID, envelope)
	if err != nil {
		return false
	}
	return bytes.Equal(expected, entryHash)
}

func verifyImmudbState(db string, txID int64, txHash, sig []byte, immudbPubKey interface{}) bool {
	payload, err := buildImmudbStatePayload(db, txID, txHash)
	if err != nil {
		return false
	}
	return VerifySignature(immudbPubKey, payload, sig)
}

// ImmudbResult is the outcome of [VerifyImmudbAnchor].
type ImmudbResult struct {
	Status AnchorStatus
	Detail string
}

// triState is the true/false/skipped result for one immudb proof component.
type triState int

const (
	triFalse triState = iota
	triTrue
	triSkipped
)

// VerifyImmudbAnchor validates an immudb anchor: the HTree inclusion proof
// (entry_hash -> tx_eh), the server's state signature over (db, tx_id,
// tx_hash), that tx_hash itself commits to tx_eh, and that entry_hash equals
// the value recomputed from THIS bundle's root_id and signed-root envelope, so a
// genuine but unrelated immudb anchor cannot be paired with another root.
//
// anchor is nil when the bundle carries none. immudbPubKey == nil skips offline
// validation; with required, an absent anchor or an unkeyed one is a failure
// instead of a skip. A non-empty expectedDB pins the database. maxAnchorDelay
// bounds how long after sealing the root may have been anchored (see
// [DefaultMaxAnchorDelay]).
func VerifyImmudbAnchor(anchor *notaryv1.ImmudbAnchor, immudbPubKey interface{}, required bool, rootID string, root *VerifiedEnvelope, expectedDB string, maxAnchorDelay time.Duration) ImmudbResult {
	if anchor == nil {
		if required {
			return ImmudbResult{AnchorFailed, "required immudb anchor is absent from bundle (Options.RequireAnchor immudb)"}
		}
		return ImmudbResult{AnchorSkipped, "no immudb anchor in bundle"}
	}
	if immudbPubKey == nil {
		if required {
			return ImmudbResult{AnchorFailed, "required immudb anchor present but no immudb public key provided (Options.RequireAnchor immudb); cannot validate"}
		}
		return ImmudbResult{AnchorSkipped, "no immudb public key provided; validation skipped"}
	}
	if k, isECDSA := immudbPubKey.(*ecdsa.PublicKey); !isECDSA || k == nil || k.Curve != elliptic.P256() {
		return ImmudbResult{AnchorFailed, "the immudb public key must be a single ECDSA P-256 key (from ParsePublicKey), not a Keyring or another key type"}
	}

	db := anchor.GetDatabase()
	if expectedDB != "" && db != expectedDB {
		return ImmudbResult{AnchorFailed, fmt.Sprintf("immudb database mismatch: the bundle's anchor is for database %q but %q was expected", clip(db), expectedDB)}
	}

	hasEntryHash := len(anchor.GetEntryHash()) > 0
	hasEH := len(anchor.GetTxEh()) > 0
	hasTxHash := len(anchor.GetTxHash()) > 0
	hasStateSig := len(anchor.GetStateSignature()) > 0
	nentries := int64(anchor.GetTxNentries())

	// The entry hash is recomputed in immudb's version 1 form (with the metadata
	// and key length fields), which is what the notary's transactions use. A
	// different version would hash its entries differently and could never match.
	if v := anchor.GetTxVersion(); v != ImmudbTxVersion && (hasEntryHash || hasEH || hasTxHash) {
		return ImmudbResult{AnchorFailed, fmt.Sprintf("unsupported immudb tx_version %d (the entry hash is defined for version %d only)", v, ImmudbTxVersion)}
	}

	// Part 1: inclusion proof (entry_hash -> tx_eh).
	inclusionStatus := triSkipped
	if hasEntryHash && hasEH && nentries > 0 {
		if verifyImmudbInclusion(anchor.GetEntryHash(), anchor.GetInclusionProof(), nentries, anchor.GetTxEh()) {
			inclusionStatus = triTrue
		} else {
			inclusionStatus = triFalse
		}
	}

	// Part 2: state signature over (db, tx_id, tx_hash).
	stateStatus := triSkipped
	if db != "" && anchor.GetTxId() > 0 && anchor.GetTxId() <= math.MaxInt64 && hasTxHash && hasStateSig {
		if verifyImmudbState(db, int64(anchor.GetTxId()), // #nosec G115 -- bounded by the condition above
			anchor.GetTxHash(), anchor.GetStateSignature(), immudbPubKey) {
			stateStatus = triTrue
		} else {
			stateStatus = triFalse
		}
	}

	// Part 3: ALH binding -- the signed tx_hash must itself commit to tx_eh,
	// otherwise a fabricated (entry_hash, proof, tx_eh) triple could be paired
	// with a genuine but unrelated signed state.
	bindingStatus := triSkipped
	if hasEH && hasTxHash {
		if verifyImmudbALHBinding(anchor) {
			bindingStatus = triTrue
		} else {
			bindingStatus = triFalse
		}
	}

	// Part 4: entry-hash binding to THIS bundle's root. Fails closed when
	// entry_hash is present but the root is unavailable.
	entryHashStatus := triSkipped
	if hasEntryHash {
		switch {
		case rootID == "" || root == nil:
			entryHashStatus = triFalse
		case verifyImmudbEntryHash(anchor.GetEntryHash(), rootID, root.Raw):
			entryHashStatus = triTrue
		default:
			entryHashStatus = triFalse
		}
	}

	absent := inclusionStatus == triSkipped && stateStatus == triSkipped && bindingStatus == triSkipped && entryHashStatus == triSkipped
	anyFalse := inclusionStatus == triFalse || stateStatus == triFalse || bindingStatus == triFalse || entryHashStatus == triFalse
	anySkipped := inclusionStatus == triSkipped || stateStatus == triSkipped || bindingStatus == triSkipped || entryHashStatus == triSkipped

	switch {
	case absent:
		return ImmudbResult{AnchorFailed, "immudb anchor proof material absent (the bundle carries no offline proof)"}
	case anyFalse:
		detail := "immudb proof failed:"
		if inclusionStatus == triFalse {
			detail += " inclusion_proof_invalid"
		}
		if stateStatus == triFalse {
			detail += " state_signature_invalid"
		}
		if bindingStatus == triFalse {
			detail += " alh_binding_invalid (tx_hash does not commit to tx_eh)"
		}
		if entryHashStatus == triFalse {
			detail += " entry_hash_invalid (anchor does not commit to bundle root_id/signed root)"
		}
		return ImmudbResult{AnchorFailed, detail}
	case anySkipped:
		// A partial proof must not read as a full pass.
		detail := "immudb proof incomplete (partial/stripped proof material):"
		if inclusionStatus == triSkipped {
			detail += " inclusion_proof_skipped"
		}
		if stateStatus == triSkipped {
			detail += " state_signature_skipped"
		}
		if bindingStatus == triSkipped {
			detail += " alh_binding_skipped"
		}
		if entryHashStatus == triSkipped {
			detail += " entry_hash_skipped"
		}
		return ImmudbResult{AnchorFailed, detail}
	default:
		if msg := anchorFreshnessFailure(anchor, root, maxAnchorDelay); msg != "" {
			return ImmudbResult{AnchorFailed, msg}
		}
		detail := "immudb inclusion proof, state signature, ALH binding, and entry-hash binding verified"
		if expectedDB == "" {
			detail += "; immudb database not pinned (no expected database supplied)"
		}
		return ImmudbResult{AnchorVerified, detail}
	}
}

// ImmudbTxVersion is the only immudb transaction header version an anchor may
// carry.
const ImmudbTxVersion = 1

const (
	// DefaultMaxAnchorDelay is how long after a root was sealed (its signed
	// notary_ts_to) its immudb anchor may have been written.
	DefaultMaxAnchorDelay = 24 * time.Hour
	// AnchorClockSkew is how far before the root's notary_ts_to the immudb
	// transaction may be stamped.
	AnchorClockSkew = 5 * time.Minute
	// NoAnchorDelayLimit disables the freshness check. It must be asked for;
	// the zero value selects [DefaultMaxAnchorDelay].
	NoAnchorDelayLimit time.Duration = -1
)

// anchorFreshnessFailure returns why the anchor transaction's time (immudb
// tx_ts, whole seconds) is not within [notary_ts_to - AnchorClockSkew,
// notary_ts_to + maxDelay], or "" when it is, or when the check is disabled.
func anchorFreshnessFailure(anchor *notaryv1.ImmudbAnchor, root *VerifiedEnvelope, maxDelay time.Duration) string {
	if maxDelay == NoAnchorDelayLimit {
		return ""
	}
	if maxDelay < 0 {
		return fmt.Sprintf("immudb anchor freshness cannot be checked: invalid maximum anchor delay %s (use NoAnchorDelayLimit to disable the check)", maxDelay)
	}
	if maxDelay == 0 {
		maxDelay = DefaultMaxAnchorDelay
	}
	txSec := anchor.GetTxTs()
	if txSec < 0 || txSec > math.MaxInt64/1000 {
		return "immudb anchor freshness cannot be checked: tx_ts is out of range"
	}
	if root == nil || root.Root == nil {
		return "immudb anchor freshness cannot be checked: no signed root"
	}
	sealedMs := root.Root.GetNotaryTsTo()
	if sealedMs < 0 {
		return "immudb anchor freshness cannot be checked: the signed root's notary_ts_to is negative"
	}
	deltaMs := txSec*1000 - sealedMs
	switch {
	case deltaMs < -AnchorClockSkew.Milliseconds():
		return fmt.Sprintf("immudb anchor predates the root it holds: tx_ts is %s before notary_ts_to (allowed clock skew %s)",
			(time.Duration(-deltaMs) * time.Millisecond).Round(time.Second), AnchorClockSkew)
	case deltaMs > maxDelay.Milliseconds():
		return fmt.Sprintf("immudb anchor is stale: it was written %s after the root was sealed (limit %s); a root anchored long after it was sealed is not an independent record from when it was sealed. Raise the limit only if a long anchor outage or a re-anchoring of previously sealed roots explains it",
			(time.Duration(deltaMs) * time.Millisecond).Round(time.Second), maxDelay)
	}
	return ""
}

// fitsInt64 reports whether every value is representable as an int64 (immudb
// transaction ids are signed 64-bit on the wire).
func fitsInt64(vs ...uint64) bool {
	for _, v := range vs {
		if v > math.MaxInt64 {
			return false
		}
	}
	return true
}
