//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package evidencetest builds notary evidence (signed roots, heads,
// envelopes, Merkle batches and verification bundles) for tests. It follows the
// audit integrity specification as a producer would, restating the payload
// types, PAE framing and signing here rather than importing them from the
// verifier, so a drift in the verifier's constants fails a test instead of
// being copied along. It does share the Merkle and hashing primitives in
// internal/audit/auditcore with the verifier; independent confirmation of those
// primitives comes from the known-answer vectors under pkg/audit/verify/testdata.
// It is imported only by tests.
package evidencetest

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"

	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	eventsv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/events/v1"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// Payload types and PAE domain, restated here on purpose: see the package doc.
const (
	PAEDomain       = "MANETU-NOTARY-v1"
	RootPayloadType = "application/vnd.manetu.notary.root.v1"
	HeadPayloadType = "application/vnd.manetu.notary.head.v1"
	BundleType      = "manetu-audit-verification-bundle"
)

// Notary is a test signer with a fixed-seed ML-DSA-87 key (signed deterministically, so fixtures are reproducible).
type Notary struct {
	Priv *mldsa.PrivateKey
	Pub  *mldsa.PublicKey
	// KeyID is the first 16 hex of SHA-384(SPKI DER).
	KeyID string
	Alg   notaryv1.HashAlgorithm
}

// NewNotary returns a deterministic notary for seedByte using hash algorithm alg.
func NewNotary(seedByte byte, alg notaryv1.HashAlgorithm) *Notary {
	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = seedByte
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		panic(err)
	}
	pub := priv.PublicKey()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	sum := mustDigest(notaryv1.HashAlgorithm_SHA_384, der)
	return &Notary{Priv: priv, Pub: pub, KeyID: hex.EncodeToString(sum)[:16], Alg: alg}
}

func mustDigest(alg notaryv1.HashAlgorithm, b []byte) []byte {
	d, err := auditcore.Digest(alg, b)
	if err != nil {
		panic(err)
	}
	return d
}

// PAE is the signed byte string of an envelope.
func PAE(payloadType string, payload []byte) []byte {
	var b []byte
	b = append(b, PAEDomain...)
	b = binary.BigEndian.AppendUint64(b, uint64(len(payloadType)))
	b = append(b, payloadType...)
	b = binary.BigEndian.AppendUint64(b, uint64(len(payload)))
	return append(b, payload...)
}

// Envelope signs payload as payloadType and returns the serialized envelope.
func (n *Notary) Envelope(payloadType string, payload []byte) []byte {
	return n.EnvelopeWith(payloadType, payload, notaryv1.SignatureAlgorithm_ML_DSA_87, n.KeyID)
}

// EnvelopeWith is Envelope with the signature's alg and key_id overridden, for
// negative tests. The signature is always a genuine one over the PAE.
func (n *Notary) EnvelopeWith(payloadType string, payload []byte, alg notaryv1.SignatureAlgorithm, keyID string) []byte {
	sig, err := n.Priv.SignDeterministic(PAE(payloadType, payload), nil)
	if err != nil {
		panic(err)
	}
	env := &notaryv1.SignedEnvelope{
		PayloadType: payloadType,
		Payload:     payload,
		Signatures:  []*notaryv1.Signature{{Alg: alg, KeyId: keyID, Sig: sig}},
	}
	return mustMarshal(env)
}

func mustMarshal(m proto.Message) []byte {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// SignRoot marshals r (filling format_version, hash_alg and key_id when unset)
// and signs it.
func (n *Notary) SignRoot(r *notaryv1.SignedRoot) []byte {
	if r.FormatVersion == 0 {
		r.FormatVersion = 2
	}
	if r.HashAlg == notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
		r.HashAlg = n.Alg
	}
	if r.KeyId == "" {
		r.KeyId = n.KeyID
	}
	return n.Envelope(RootPayloadType, mustMarshal(r))
}

// SignHead marshals h (filling format_version, hash_alg and key_id when unset)
// and signs it.
func (n *Notary) SignHead(h *notaryv1.SignedHead) []byte {
	if h.FormatVersion == 0 {
		h.FormatVersion = 2
	}
	if h.HashAlg == notaryv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED {
		h.HashAlg = n.Alg
	}
	if h.KeyId == "" {
		h.KeyId = n.KeyID
	}
	return n.Envelope(HeadPayloadType, mustMarshal(h))
}

// RecordPB serializes an AccessRecord with the given metadata.id and a payload
// that makes distinct (id, tag) pairs distinct byte strings.
func RecordPB(id, tag string) []byte {
	return mustMarshal(&eventsv1.AccessRecord{
		Metadata:  &eventsv1.AccessRecord_Metadata{Id: id},
		Operation: tag,
		Resource:  "mrn:test:" + id,
	})
}

// RootID recomputes a root id the way the notary does.
func RootID(alg notaryv1.HashAlgorithm, partition uint32, from, to uint64, treeSize uint64) string {
	kind := "batch"
	if treeSize == 0 {
		kind = "heartbeat"
	}
	b := []byte(kind)
	b = binary.BigEndian.AppendUint32(b, partition)
	b = binary.BigEndian.AppendUint64(b, from)
	b = binary.BigEndian.AppendUint64(b, to)
	return b64url(mustDigest(alg, b))
}

// Leaf is one record of a batch.
type Leaf struct {
	RecordPB []byte
	Offset   int64
}

// Batch is one sealed root and the bundled records proving its leaves.
type Batch struct {
	RootID   string
	Root     *notaryv1.SignedRoot
	Envelope []byte
	Records  []*notaryv1.BundledRecord
}

// BatchOpts tune a built batch.
type BatchOpts struct {
	Partition    uint32
	NotaryTs     int64
	PrevRootID   string
	PrevRootHash []byte
	Retention    *notaryv1.RetentionPolicy
	// Mutate, when set, is applied to the SignedRoot after the tree is built
	// and before signing (negative tests).
	Mutate func(*notaryv1.SignedRoot)
}

// PositionedLeaf is the leaf preimage digest (format_version 2): u32 P || i64 O ||
// u64 index || i64 notary_ts || leaf hash || u32 len(id) || id, digested. This is a
// deliberately independent copy of verify.PositionedLeafHash, so a change to one
// layout cannot silently carry the other along.
func PositionedLeaf(alg notaryv1.HashAlgorithm, partition uint32, offset int64, index uint64, ts int64, leafHash []byte, id string) []byte {
	b := binary.BigEndian.AppendUint32(nil, partition)
	b = binary.BigEndian.AppendUint64(b, uint64(offset)) // #nosec G115 -- test fixture, bit-pattern or small value
	b = binary.BigEndian.AppendUint64(b, index)
	b = binary.BigEndian.AppendUint64(b, uint64(ts)) // #nosec G115 -- test fixture, bit-pattern or small value
	b = append(b, leafHash...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(id))) // #nosec G115 -- test fixture, short id
	b = append(b, id...)
	return mustDigest(alg, b)
}

// BuildBatch builds and signs a batch root over leaves (which must be in offset
// order) and the BundledRecord for each.
func (n *Notary) BuildBatch(o BatchOpts, leaves ...Leaf) *Batch {
	alg := n.Alg
	if len(leaves) == 0 {
		panic("BuildBatch needs at least one leaf")
	}
	hashes := make([][]byte, len(leaves))
	positioned := make([][]byte, len(leaves))
	for i, l := range leaves {
		hashes[i] = mustDigest(alg, l.RecordPB)
		positioned[i] = PositionedLeaf(alg, o.Partition, l.Offset, uint64(i), o.NotaryTs, hashes[i], embeddedID(l.RecordPB))
	}
	tree := auditcore.BuildTree(alg, positioned)
	rootHash, err := auditcore.Root(tree)
	if err != nil {
		panic(err)
	}
	from, to := uint64(leaves[0].Offset), uint64(leaves[len(leaves)-1].Offset) // #nosec G115 -- test fixture, bit-pattern or small value
	root := &notaryv1.SignedRoot{
		FormatVersion: 2, HashAlg: alg, KeyId: n.KeyID,
		RootId:   RootID(alg, o.Partition, from, to, uint64(len(leaves))),
		RootHash: rootHash, TreeSize: uint64(len(leaves)),
		Partition: o.Partition, PartitionCount: 1, FromSeq: from, ToSeq: to,
		PrevRootId: o.PrevRootID, PrevRootHash: o.PrevRootHash,
		NotaryTsFrom: o.NotaryTs - 1000, NotaryTsTo: o.NotaryTs,
		Retention: o.Retention,
	}
	if o.Mutate != nil {
		o.Mutate(root)
	}
	b := &Batch{RootID: root.RootId, Root: root, Envelope: n.SignRoot(root)}
	for i, l := range leaves {
		steps, err := auditcore.InclusionProof(tree, i)
		if err != nil {
			panic(err)
		}
		proof := &notaryv1.MerkleProof{LeafIndex: uint64(i), Partition: o.Partition, Offset: l.Offset, NotaryTs: o.NotaryTs}
		for _, s := range steps {
			side := notaryv1.MerkleProof_Step_RIGHT
			if s.Side == auditcore.SideLeft {
				side = notaryv1.MerkleProof_Step_LEFT
			}
			proof.AuditPath = append(proof.AuditPath, &notaryv1.MerkleProof_Step{Hash: s.Hash, Side: side})
		}
		b.Records = append(b.Records, &notaryv1.BundledRecord{
			RecordId: embeddedID(l.RecordPB), RootId: root.RootId, RecordPb: l.RecordPB,
			HashAlg: alg, LeafHash: hashes[i], Proof: proof,
		})
	}
	return b
}

// BuildHeartbeat builds and signs a heartbeat root (no leaves) that re-asserts
// lastToSeq as both ends of its covered range. A partition that has sealed
// nothing signs one over math.MaxUint64, the offset -1 carried as an unsigned
// value.
func (n *Notary) BuildHeartbeat(o BatchOpts, lastToSeq uint64) *Batch {
	pre := append([]byte("heartbeat"), binary.BigEndian.AppendUint32(nil, o.Partition)...)
	pre = binary.BigEndian.AppendUint64(pre, lastToSeq)
	root := &notaryv1.SignedRoot{
		FormatVersion: 2, HashAlg: n.Alg, KeyId: n.KeyID,
		RootId:   RootID(n.Alg, o.Partition, lastToSeq, lastToSeq, 0),
		RootHash: mustDigest(n.Alg, pre), TreeSize: 0,
		Partition: o.Partition, PartitionCount: 1, FromSeq: lastToSeq, ToSeq: lastToSeq,
		PrevRootId: o.PrevRootID, PrevRootHash: o.PrevRootHash,
		NotaryTsFrom: o.NotaryTs, NotaryTsTo: o.NotaryTs,
		Retention: o.Retention,
	}
	if o.Mutate != nil {
		o.Mutate(root)
	}
	return &Batch{RootID: root.RootId, Root: root, Envelope: n.SignRoot(root)}
}

func embeddedID(pb []byte) string {
	var r eventsv1.AccessRecord
	if err := proto.Unmarshal(pb, &r); err != nil {
		panic(err)
	}
	return r.GetMetadata().GetId()
}

// NewBundle assembles a verification bundle from batches.
func NewBundle(batches ...*Batch) *notaryv1.VerificationBundle {
	b := &notaryv1.VerificationBundle{
		Type: BundleType, SchemaMajor: 1,
		SignedRoots: map[string][]byte{},
		AnchorRefs:  map[string]*notaryv1.AnchorRefs{},
	}
	for _, bt := range batches {
		b.SignedRoots[bt.RootID] = bt.Envelope
		b.Records = append(b.Records, bt.Records...)
	}
	return b
}

// Marshal serializes a bundle (.mpeb).
func Marshal(b *notaryv1.VerificationBundle) []byte { return mustMarshal(b) }

func b64url(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	out := make([]byte, 0, (len(b)*8+5)/6)
	var acc uint32
	bits := 0
	for _, c := range b {
		acc = acc<<8 | uint32(c)
		bits += 8
		for bits >= 6 {
			bits -= 6
			out = append(out, enc[(acc>>uint(bits))&0x3f])
		}
	}
	if bits > 0 {
		out = append(out, enc[(acc<<uint(6-bits))&0x3f])
	}
	return string(out)
}

// S3Key is the object key the batch's root is stored under in the S3 layout.
func (b *Batch) S3Key() string {
	return auditcore.S3RootKey(b.Root.GetPartition(), b.Root.GetNotaryTsTo(), b.Root.GetRootId())
}

// S3Anchor returns the anchor refs of an s3 anchor, bucket "evidence-bucket" at
// the given key, whose content digest binds to envelope under alg.
func S3Anchor(alg notaryv1.HashAlgorithm, envelope []byte, key string) *notaryv1.AnchorRefs {
	return &notaryv1.AnchorRefs{Refs: []*notaryv1.AnchorRef{{Anchor: &notaryv1.AnchorRef_S3{S3: &notaryv1.S3Anchor{
		Bucket: "evidence-bucket", Key: key, VersionId: "v1",
		DigestAlg: alg, ContentDigest: mustDigest(alg, envelope),
	}}}}}
}

// ImmudbAnchor builds a genuine single-entry immudb transaction holding
// envelope under rootID, with its state signed by key (ECDSA P-256 over
// SHA-256, as immudb signs). ts is the transaction time in epoch seconds. The
// accumulator and state-signature layout are written out here with the standard
// library; only the HTree leaf comes from the shared auditcore package.
func ImmudbAnchor(key *ecdsa.PrivateKey, database, rootID string, envelope []byte, ts int64) *notaryv1.AnchorRefs {
	entry, err := auditcore.ImmudbHTreeLeaf([]byte(rootID), envelope)
	if err != nil {
		panic(err)
	}
	const txID, version, blTxID = 3, 1, 2
	prev, blRoot := make([]byte, 32), make([]byte, 32)
	var inner []byte
	inner = binary.BigEndian.AppendUint64(inner, uint64(ts)) // #nosec G115 -- test fixture, bit-pattern or small value
	inner = binary.BigEndian.AppendUint16(inner, version)
	inner = binary.BigEndian.AppendUint16(inner, 0) // no metadata
	inner = binary.BigEndian.AppendUint32(inner, 1) // one entry
	inner = append(inner, entry...)
	inner = binary.BigEndian.AppendUint64(inner, blTxID)
	inner = append(inner, blRoot...)
	innerSum := sha256.Sum256(inner)
	var alhIn []byte
	alhIn = binary.BigEndian.AppendUint64(alhIn, txID)
	alhIn = append(alhIn, prev...)
	alhIn = append(alhIn, innerSum[:]...)
	alh := sha256.Sum256(alhIn)

	var state []byte
	state = binary.BigEndian.AppendUint32(state, uint32(len(database))) // #nosec G115 -- test fixture, bit-pattern or small value
	state = append(state, database...)
	state = binary.BigEndian.AppendUint64(state, txID)
	state = append(state, alh[:]...)
	digest := sha256.Sum256(state)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		panic(err)
	}
	return &notaryv1.AnchorRefs{Refs: []*notaryv1.AnchorRef{{Anchor: &notaryv1.AnchorRef_Immudb{Immudb: &notaryv1.ImmudbAnchor{
		TxId: txID, Database: database, TxHash: alh[:], TxNentries: 1, TxEh: entry, EntryHash: entry,
		StateSignature: sig, TxTs: ts, TxVersion: version, TxBlTxId: blTxID, TxBlRoot: blRoot, TxPrevAlh: prev,
	}}}}}
}
