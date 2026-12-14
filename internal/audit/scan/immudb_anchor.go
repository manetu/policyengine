//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/pkg/audit/verify"
)

// This file is part of the immudb anchor client: the anchor reference and the
// proof check of a root's anchoring transaction.

// --- immudb ALH recomputation: delegated to pkg/audit/verify so the scan and
// the offline verifier share one implementation ---

var zeroHash32 = make([]byte, 32)

// parseTxHeader converts the grpc-gateway JSON TxHeader into
// verify.ImmudbALHFields. Absent hashes default to the 32-zero digest
// (grpc-gateway omits empty fields), and a header carrying non-empty metadata
// is not ALH-recomputable from its JSON projection and is rejected.
func parseTxHeader(h immudbTxHeader) (verify.ImmudbALHFields, error) {
	if h.EH == "" {
		return verify.ImmudbALHFields{}, fmt.Errorf("immudb: tx header has no eH; cannot recompute ALH")
	}
	if len(h.Metadata) > 0 && string(h.Metadata) != "null" && strings.TrimSpace(string(h.Metadata)) != "{}" {
		return verify.ImmudbALHFields{}, fmt.Errorf("immudb: tx header carries non-empty metadata; not ALH-recomputable from its JSON projection")
	}
	eh, err := base64.StdEncoding.DecodeString(h.EH)
	if err != nil {
		return verify.ImmudbALHFields{}, fmt.Errorf("immudb: malformed eH: %w", err)
	}
	prevAlh := zeroHash32
	if h.PrevAlh != "" {
		prevAlh, err = base64.StdEncoding.DecodeString(h.PrevAlh)
		if err != nil {
			return verify.ImmudbALHFields{}, fmt.Errorf("immudb: malformed prevAlh: %w", err)
		}
	}
	blRoot := zeroHash32
	if h.BlRoot != "" {
		blRoot, err = base64.StdEncoding.DecodeString(h.BlRoot)
		if err != nil {
			return verify.ImmudbALHFields{}, fmt.Errorf("immudb: malformed blRoot: %w", err)
		}
	}
	return verify.ImmudbALHFields{
		TxID:     headerLong(h.ID),
		PrevALH:  prevAlh,
		TS:       headerLong(h.TS),
		Version:  headerLong(h.Version),
		Nentries: headerLong(h.Nentries),
		EH:       eh,
		BlTxID:   headerLong(h.BlTxID),
		BlRoot:   blRoot,
	}, nil
}

// AnchorRef fetches and assembles the immudb AnchorRef for root -- the same
// material VerifyAnchorProof cryptographically checks, exposed so a caller (e.g.
// BuildCounterExampleBundle) can embed genuine, independently re-verifiable proof
// material into a portable bundle rather than a bare re-assertion of "verified".
// The anchored value is the root's serialized signed envelope, verbatim.
func (c *ImmudbClient) AnchorRef(ctx context.Context, root EnumeratedRoot) (*notaryv1.AnchorRef, error) {
	im, err := c.immudbAnchor(ctx, root)
	if err != nil {
		return nil, err
	}
	return &notaryv1.AnchorRef{Anchor: &notaryv1.AnchorRef_Immudb{Immudb: im}}, nil
}

func (c *ImmudbClient) immudbAnchor(ctx context.Context, root EnumeratedRoot) (*notaryv1.ImmudbAnchor, error) {
	entry, err := c.verifiableGet(ctx, root.RootID)
	if err != nil {
		return nil, fmt.Errorf("immudb: anchor-ref: fetch failed for root %q: %w", root.RootID, err)
	}
	if entry == nil {
		return nil, newProofFailure("root %q not found in immudb KV store", root.RootID)
	}
	valueBytes, err := base64.StdEncoding.DecodeString(entry.Entry.Value)
	if err != nil {
		return nil, newProofFailure("malformed entry value for root %q: %v", root.RootID, err)
	}
	header := entry.VerifiableTx.Tx.Header
	fields, err := parseTxHeader(header)
	if err != nil {
		return nil, newProofFailure("%v", err)
	}
	alh, err := verify.ComputeImmudbALH(fields)
	if err != nil {
		return nil, newProofFailure("%v", err)
	}
	entryHash, err := auditcore.ImmudbHTreeLeaf([]byte(root.RootID), valueBytes)
	if err != nil {
		return nil, newProofFailure("%v", err)
	}
	proof := make([][]byte, len(entry.InclusionProof.Terms))
	for i, term := range entry.InclusionProof.Terms {
		if proof[i], err = base64.StdEncoding.DecodeString(term); err != nil {
			return nil, newProofFailure("malformed inclusion proof term %d: %v", i, err)
		}
	}
	var stateSig []byte
	if sig := entry.VerifiableTx.Signature.Signature; sig != "" {
		if stateSig, err = base64.StdEncoding.DecodeString(sig); err != nil {
			return nil, newProofFailure("malformed state signature: %v", err)
		}
	}
	// The key immudb reports beside its signature is advisory only (never a
	// trust root); an undecodable one is simply left out.
	statePub, _ := base64.StdEncoding.DecodeString(entry.VerifiableTx.Signature.PublicKey)
	// The header fields are range-checked by verify.ComputeImmudbALH above:
	// tx_id and bl_tx_id must be non-negative, version is 0 or 1, and nentries
	// must fit the uint16 (v0) / uint32 (v1) it is encoded as. The narrowing
	// conversions below rely on that.
	// The database is carried in "database": immudb's wire response never echoes
	// a database name beside the state signature.
	return &notaryv1.ImmudbAnchor{
		TxId:           uint64(fields.TxID), // #nosec G115 -- non-negative, checked by ComputeImmudbALH
		Database:       c.Database,
		InclusionProof: proof,
		TxHash:         alh,
		TxNentries:     uint32(fields.Nentries), // #nosec G115 -- bounded by ComputeImmudbALH
		TxEh:           fields.EH,
		StateSignature: stateSig,
		StatePubkey:    statePub,
		EntryHash:      entryHash,
		TxTs:           fields.TS,
		TxVersion:      int32(fields.Version), // #nosec G115 -- bounded by ComputeImmudbALH
		TxBlTxId:       uint64(fields.BlTxID), // #nosec G115 -- non-negative, checked by ComputeImmudbALH
		TxBlRoot:       fields.BlRoot,
		TxPrevAlh:      fields.PrevALH,
	}, nil
}

// VerifyAnchorProof validates root's immudb anchor-inclusion proof: the
// HTree inclusion proof (entry_hash -> tx_eh), the server's signed
// ImmutableState over (db, tx_id, tx_hash), that tx_hash itself is immudb's
// recomputed ALH (ComputeImmudbALH-equivalent) binding to tx_eh, and that
// entry_hash equals the independently recomputed value from THIS root's own
// root-id and serialized signed envelope -- delegating that full four-part check
// to pkg/audit/verify.VerifyImmudbAnchor, the exact same primitive the offline
// bundle verifier uses, so the two never drift on what "verified" means.
//
// The root's signature is not checked here (the scan checks it separately,
// rootSignatureDetail); the signed notary_ts_to used for the anchor-delay bound
// is read from the root's decoded payload.
func (c *ImmudbClient) VerifyAnchorProof(ctx context.Context, root EnumeratedRoot, pubKey interface{}) (AnchorProofResult, error) {
	anchor, err := c.immudbAnchor(ctx, root)
	if err != nil {
		var pf *proofFailure
		if errors.As(err, &pf) {
			return AnchorProofResult{OK: false, Detail: pf.Error()}, nil
		}
		return AnchorProofResult{}, fmt.Errorf("immudb: verify-anchor-proof: %w", err)
	}
	env := &verify.VerifiedEnvelope{Raw: root.Envelope, PayloadType: verify.RootPayloadType, Root: root.Root}
	result := verify.VerifyImmudbAnchor(anchor, pubKey, true, root.RootID, env, "", c.MaxAnchorDelay)
	return AnchorProofResult{OK: result.Status == verify.AnchorVerified, Detail: result.Detail}, nil
}
