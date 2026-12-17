//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

// Spec conformance vectors.
//
// The generator below (generateSpecVectors) computes every vector from the
// specification alone, using only crypto/mldsa (to sign), the standard hashes and
// encoding/binary for the primitives, and the generated protobuf types to
// serialize envelopes and bundles. It deliberately does not call the verifier
// under test (Merkle trees, positioned leaves, root ids, PAE, key ids and the
// immudb formulas are restated here). internal/audit/evidencetest, which mirrors
// a producer, builds the two bundle-level fixtures.
//
// TestSpecVectorsUpToDate regenerates the vectors in memory and fails if they
// differ from testdata/spec-vectors/vectors.json. TestSpecVectors* then run the
// real verifier against every vector in the checked-in file.
//
// Regenerate with:
//
//	go test ./pkg/audit/verify -run TestSpecVectorsUpToDate -update-spec-vectors

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

var updateSpecVectors = flag.Bool("update-spec-vectors", false, "rewrite testdata/spec-vectors/vectors.json from the generator")

const specVectorsPath = "testdata/spec-vectors/vectors.json"

// ---- vector schema ----------------------------------------------------------
//
// Byte strings are lowercase hex. 64-bit integers are decimal strings (JSON
// numbers are not exact above 2^53). Small integers are JSON numbers.

type specVectors struct {
	Note            string          `json:"note"`
	PAE             []paeVec        `json:"pae"`
	Hash            []hashVec       `json:"hash"`
	KeyID           []keyIDVec      `json:"key_id"`
	PositionedLeaf  []leafVec       `json:"positioned_leaf"`
	MerkleTree      []merkleVec     `json:"merkle_tree"`
	AuditPath       []auditPathVec  `json:"audit_path"`
	InclusionProof  []inclusionVec  `json:"inclusion_proof"`
	RootID          []rootIDVec     `json:"root_id"`
	SignedEnvelope  signedEnvelopes `json:"signed_envelope"`
	Bundle          []bundleVec     `json:"bundle"`
	ImmudbALH       []alhVec        `json:"alh"`
	ImmudbEntryHash []entryHashVec  `json:"immudb_entry_hash"`
	HTreeIndex0     []htreeVec      `json:"htree_index0"`
	DurationMS      []durationVec   `json:"duration_ms"`
}

type paeVec struct {
	Name        string `json:"name"`
	PayloadType string `json:"payload_type"`
	PayloadHex  string `json:"payload_hex"`
	PAEHex      string `json:"pae_hex"`
}

type hashVec struct {
	HashAlg    string `json:"hash_alg"`
	HashAlgNum int32  `json:"hash_alg_value"`
	Supported  bool   `json:"supported"`
	DigestLen  int    `json:"digest_len,omitempty"`
	InputHex   string `json:"input_hex,omitempty"`
	DigestHex  string `json:"digest_hex,omitempty"`
}

type keyIDVec struct {
	SeedHex   string `json:"mldsa87_seed_hex"`
	PublicHex string `json:"public_key_hex"`
	SPKIHex   string `json:"spki_der_hex"`
	KeyID     string `json:"key_id"`
}

type leafVec struct {
	HashAlg     string `json:"hash_alg"`
	Partition   uint32 `json:"partition"`
	Offset      string `json:"offset"`
	Index       string `json:"index"`
	NotaryTs    string `json:"notary_ts"`
	ID          string `json:"id"` // the record id, UTF-8; bound into the leaf as u32be(len) || id
	RecordPB    string `json:"record_pb_hex"`
	LeafHash    string `json:"leaf_hash_hex"`
	PreimageHex string `json:"preimage_hex"`
	Positioned  string `json:"positioned_leaf_hex"`
}

type merkleVec struct {
	HashAlg string   `json:"hash_alg"`
	Leaves  []string `json:"leaf_data_hex"` // tree of size n uses the first n
	Roots   []string `json:"roots_hex"`     // Roots[n-1] is the root of the tree of size n
}

type auditPathVec struct {
	TreeSize  int      `json:"tree_size"`
	LeafIndex int      `json:"leaf_index"`
	Sides     []string `json:"sides"` // bottom-up: the side the sibling is on
}

type proofStepVec struct {
	Side string `json:"side"`
	Hash string `json:"hash_hex"`
}

type inclusionVec struct {
	HashAlg   string         `json:"hash_alg"`
	TreeSize  int            `json:"tree_size"`
	LeafIndex int            `json:"leaf_index"`
	LeafData  string         `json:"leaf_data_hex"`
	Path      []proofStepVec `json:"audit_path"`
	RootHex   string         `json:"root_hex"`
}

type rootIDVec struct {
	HashAlg     string `json:"hash_alg"`
	Kind        string `json:"kind"`
	TreeSize    int    `json:"tree_size"`
	Partition   uint32 `json:"partition"`
	FromSeq     string `json:"from_seq"`
	ToSeq       string `json:"to_seq"`
	PreimageHex string `json:"preimage_hex"`
	RootID      string `json:"root_id"`
}

type pinnedKeyVec struct {
	Name    string `json:"name"`
	SPKIHex string `json:"spki_der_hex"`
	KeyID   string `json:"key_id"`
}

type signedEnvelopes struct {
	Keys    []pinnedKeyVec `json:"keys"`
	Vectors []envelopeVec  `json:"vectors"`
}

type envelopeExpect struct {
	Outcome     string `json:"outcome"` // "accept" or "reject"
	FailureKind string `json:"failure_kind,omitempty"`
	PayloadType string `json:"payload_type,omitempty"`
	KeyID       string `json:"key_id,omitempty"`
}

type envelopeVec struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	PinnedKeys   []string       `json:"pinned_keys"`  // names from keys[]
	AcceptTypes  []string       `json:"accept_types"` // empty: root or head
	EnvelopeHex  string         `json:"envelope_hex"` // serialized SignedEnvelope
	SignedPAEHex string         `json:"signed_pae_hex,omitempty"`
	Expect       envelopeExpect `json:"expect"`
}

type duplicateFinding struct {
	Kind     string   `json:"kind"` // duplicate-id-identical or duplicate-id-conflict
	RecordID string   `json:"record_id"`
	Offsets  []string `json:"offsets"`
}

type bundleExpect struct {
	ExitCode        int                `json:"exit_code"`
	SetStatus       string             `json:"set_status,omitempty"`
	RecordStatuses  []string           `json:"record_statuses,omitempty"` // in bundle record order
	DistinctRecords int                `json:"distinct_records,omitempty"`
	Findings        []duplicateFinding `json:"findings,omitempty"`
	HashAlgMixed    bool               `json:"hash_alg_mixed,omitempty"`
	ChainStatus     string             `json:"chain_status,omitempty"`
}

type bundleVec struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	PinnedKeys  []string     `json:"pinned_keys"`
	TrustedNow  string       `json:"trusted_now_ms"`
	BundleHex   string       `json:"bundle_hex"` // serialized VerificationBundle
	Expect      bundleExpect `json:"expect"`
}

type alhVec struct {
	Version   int    `json:"version"`
	TxID      string `json:"tx_id"`
	PrevALH   string `json:"prev_alh_hex"`
	Ts        string `json:"ts"`
	NEntries  int    `json:"nentries"`
	EH        string `json:"eH_hex"`
	BlTxID    string `json:"bl_tx_id"`
	BlRoot    string `json:"bl_root_hex"`
	InnerHash string `json:"inner_hash_hex"`
	ALH       string `json:"alh_hex"`
}

type entryHashVec struct {
	RootID    string `json:"root_id"`
	ValueHex  string `json:"value_hex"`
	EntryHash string `json:"entry_hash_hex"`
}

type htreeVec struct {
	NEntries  int      `json:"nentries"`
	EntryHash string   `json:"entry_hash_hex"`
	Proof     []string `json:"inclusion_proof_hex"`
	EH        string   `json:"eH_hex"`
	Valid     bool     `json:"valid"`
	Note      string   `json:"note,omitempty"`
}

type durationVec struct {
	P     string `json:"p"`
	MS    string `json:"ms,omitempty"`
	Error bool   `json:"error,omitempty"`
}

// ---- independent primitives -------------------------------------------------

func gAlgName(a notaryv1.HashAlgorithm) string { return a.String() }

func gSum(a notaryv1.HashAlgorithm, b []byte) []byte {
	switch a {
	case notaryv1.HashAlgorithm_SHA_384:
		s := sha512.Sum384(b)
		return s[:]
	case notaryv1.HashAlgorithm_SHA_256:
		s := sha256.Sum256(b)
		return s[:]
	}
	panic("generator: unsupported hash alg")
}

func gSHA256(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func hx(b []byte) string { return hex.EncodeToString(b) }

func u16(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }
func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func i64(n int64) []byte  { return binary.BigEndian.AppendUint64(nil, uint64(n)) } // #nosec G115 -- two's complement

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func gPAE(payloadType string, payload []byte) []byte {
	return cat([]byte("MANETU-NOTARY-v1"), u64(uint64(len(payloadType))), []byte(payloadType), u64(uint64(len(payload))), payload)
}

// pat is a deterministic byte pattern: n bytes (start + 7i) mod 256.
func pat(n, start int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((start + 7*i) & 0xff)
	}
	return b
}

// RFC 6962 section 2.1 recursive Merkle tree hash and audit path (PATH), with
// leaf data being the input to the 0x00-prefixed leaf hash.
func largestPow2Below(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

func mth(a notaryv1.HashAlgorithm, d [][]byte) []byte {
	if len(d) == 1 {
		return gSum(a, cat([]byte{0}, d[0]))
	}
	k := largestPow2Below(len(d))
	return gSum(a, cat([]byte{1}, mth(a, d[:k]), mth(a, d[k:])))
}

func gPath(a notaryv1.HashAlgorithm, m int, d [][]byte) []proofStepVec {
	if len(d) == 1 {
		return nil
	}
	k := largestPow2Below(len(d))
	if m < k {
		return append(gPath(a, m, d[:k]), proofStepVec{Side: "RIGHT", Hash: hx(mth(a, d[k:]))})
	}
	return append(gPath(a, m-k, d[k:]), proofStepVec{Side: "LEFT", Hash: hx(mth(a, d[:k]))})
}

// mldsa87SPKI is the DER SubjectPublicKeyInfo of an ML-DSA-87 public key
// (RFC 9881): SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.19 }, BIT STRING },
// the OID with no parameters and the BIT STRING holding the 2592-byte key.
func mldsa87SPKI(pub []byte) []byte {
	return cat([]byte{
		0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
		0x03, 0x82, 0x0a, 0x21, 0x00,
	}, pub)
}

func seedKey(b byte) *mldsa.PrivateKey {
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{b}, mldsa.PrivateKeySize))
	if err != nil {
		panic(err)
	}
	return k
}

func gKeyID(pub []byte) string {
	return hx(gSum(notaryv1.HashAlgorithm_SHA_384, mldsa87SPKI(pub)))[:16]
}

func dec(n int64) string   { return strconv.FormatInt(n, 10) }
func decu(n uint64) string { return strconv.FormatUint(n, 10) }

var bothAlgs = []notaryv1.HashAlgorithm{notaryv1.HashAlgorithm_SHA_384, notaryv1.HashAlgorithm_SHA_256}

// ---- generator --------------------------------------------------------------

func generateSpecVectors() specVectors {
	v := specVectors{Note: "Generated by pkg/audit/verify/spec_vectors_test.go; see README.md. Do not edit by hand."}
	v.PAE = genPAE()
	v.Hash = genHash()
	v.KeyID = genKeyID()
	v.PositionedLeaf = genPositionedLeaf()
	v.MerkleTree, v.AuditPath, v.InclusionProof = genMerkle()
	v.RootID = genRootID()
	v.SignedEnvelope = genEnvelopes()
	v.Bundle = genBundles()
	v.ImmudbALH, v.ImmudbEntryHash, v.HTreeIndex0 = genImmudb()
	v.DurationMS = genDurations()
	return v
}

func genPAE() []paeVec {
	root, head := "application/vnd.manetu.notary.root.v1", "application/vnd.manetu.notary.head.v1"
	long := bytes.Repeat([]byte{0xab}, 300)
	var out []paeVec
	for _, c := range []struct {
		name, pt string
		payload  []byte
	}{
		{"root-empty-payload", root, nil},
		{"root-short-payload", root, []byte("abc")},
		{"head-short-payload", head, []byte("abc")},
		{"root-300-byte-payload", root, long},
		{"empty-type-and-payload", "", nil},
	} {
		out = append(out, paeVec{Name: c.name, PayloadType: c.pt, PayloadHex: hx(c.payload), PAEHex: hx(gPAE(c.pt, c.payload))})
	}
	return out
}

func genHash() []hashVec {
	var out []hashVec
	for _, a := range bothAlgs {
		for _, in := range [][]byte{nil, []byte("abc"), []byte("MANETU-NOTARY-v1"), pat(200, 5)} {
			d := gSum(a, in)
			out = append(out, hashVec{HashAlg: gAlgName(a), HashAlgNum: int32(a), Supported: true, DigestLen: len(d), InputHex: hx(in), DigestHex: hx(d)})
		}
	}
	out = append(out,
		hashVec{HashAlg: "HASH_ALGORITHM_UNSPECIFIED", HashAlgNum: 0},
		hashVec{HashAlg: "UNKNOWN_99", HashAlgNum: 99},
	)
	return out
}

func genKeyID() []keyIDVec {
	var out []keyIDVec
	for _, b := range []byte{0x07, 0x09, 0x00} {
		priv := seedKey(b)
		pub := priv.PublicKey().Bytes()
		out = append(out, keyIDVec{
			SeedHex: hx(priv.Bytes()), PublicHex: hx(pub), SPKIHex: hx(mldsa87SPKI(pub)), KeyID: gKeyID(pub),
		})
	}
	return out
}

func genPositionedLeaf() []leafVec {
	type c struct {
		p       uint32
		o       int64
		idx     uint64
		ts      int64
		id, tag string
	}
	cases := []c{
		{0, 0, 0, 0, "rec-a", "x"},
		{2, 10, 1, 1_900_000_000_000, "rec-b", "x"},
		{4294967295, math.MaxInt64, math.MaxUint64, -1, "rec-c", "edge"},
		{1, 5, 2, 1_900_000_000_000, "", "empty-id"},                        // a zero-length id still carries its u32 length prefix
		{1, 6, 3, 1_900_000_000_000, "rec-\u00e9\u4e16-\U0001F512", "utf8"}, // multi-byte UTF-8: the prefix counts bytes, not runes
	}
	var out []leafVec
	for _, a := range bothAlgs {
		for _, k := range cases {
			rec := evidencetest.RecordPB(k.id, k.tag)
			lh := gSum(a, rec)
			pre := cat(u32(k.p), i64(k.o), u64(k.idx), i64(k.ts), lh, u32(uint32(len(k.id))), []byte(k.id)) // #nosec G115 -- short test id
			out = append(out, leafVec{
				HashAlg: gAlgName(a), Partition: k.p, Offset: dec(k.o), Index: decu(k.idx), NotaryTs: dec(k.ts), ID: k.id,
				RecordPB: hx(rec), LeafHash: hx(lh), PreimageHex: hx(pre), Positioned: hx(gSum(a, pre)),
			})
		}
	}
	return out
}

func leafData(a notaryv1.HashAlgorithm, n int) [][]byte {
	d := make([][]byte, n)
	for i := range d {
		d[i] = gSum(a, []byte(fmt.Sprintf("leaf-%d", i)))
	}
	return d
}

func genMerkle() ([]merkleVec, []auditPathVec, []inclusionVec) {
	var trees []merkleVec
	for _, a := range bothAlgs {
		d := leafData(a, 17)
		mv := merkleVec{HashAlg: gAlgName(a)}
		for _, l := range d {
			mv.Leaves = append(mv.Leaves, hx(l))
		}
		for n := 1; n <= 17; n++ {
			mv.Roots = append(mv.Roots, hx(mth(a, d[:n])))
		}
		trees = append(trees, mv)
	}
	var paths []auditPathVec
	d384 := leafData(notaryv1.HashAlgorithm_SHA_384, 17)
	for n := 1; n <= 17; n++ {
		for i := 0; i < n; i++ {
			var sides []string
			for _, s := range gPath(notaryv1.HashAlgorithm_SHA_384, i, d384[:n]) {
				sides = append(sides, s.Side)
			}
			paths = append(paths, auditPathVec{TreeSize: n, LeafIndex: i, Sides: sides})
		}
	}
	var proofs []inclusionVec
	add := func(a notaryv1.HashAlgorithm, n int) {
		d := leafData(a, n)
		for i := 0; i < n; i++ {
			proofs = append(proofs, inclusionVec{
				HashAlg: gAlgName(a), TreeSize: n, LeafIndex: i, LeafData: hx(d[i]),
				Path: gPath(a, i, d), RootHex: hx(mth(a, d)),
			})
		}
	}
	for _, n := range []int{1, 2, 3, 5, 6, 7, 8, 9, 17} {
		add(notaryv1.HashAlgorithm_SHA_384, n)
	}
	add(notaryv1.HashAlgorithm_SHA_256, 7)
	return trees, paths, proofs
}

func gRootID(a notaryv1.HashAlgorithm, kind string, p uint32, from, to uint64) (pre []byte, id string) {
	pre = cat([]byte(kind), u32(p), u64(from), u64(to))
	return pre, b64u(gSum(a, pre))
}

func b64u(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out []byte
	for i := 0; i < len(b); i += 3 {
		var chunk [3]byte
		n := copy(chunk[:], b[i:])
		w := uint32(chunk[0])<<16 | uint32(chunk[1])<<8 | uint32(chunk[2])
		for j := 0; j < n+1; j++ {
			out = append(out, enc[(w>>(18-6*uint(j)))&0x3f])
		}
	}
	return string(out)
}

const sentinelSeq = math.MaxUint64 // -1 as i64be: the partition never sealed a batch

func genRootID() []rootIDVec {
	type c struct {
		kind     string
		size     int
		p        uint32
		from, to uint64
	}
	cases := []c{
		{"batch", 5, 3, 100, 100},
		{"heartbeat", 0, 3, 100, 100},
		{"batch", 17, 0, 0, 999},
		{"heartbeat", 0, 7, sentinelSeq, sentinelSeq},
	}
	var out []rootIDVec
	for _, a := range bothAlgs {
		for _, k := range cases {
			pre, id := gRootID(a, k.kind, k.p, k.from, k.to)
			out = append(out, rootIDVec{
				HashAlg: gAlgName(a), Kind: k.kind, TreeSize: k.size, Partition: k.p,
				FromSeq: decu(k.from), ToSeq: decu(k.to), PreimageHex: hx(pre), RootID: id,
			})
		}
	}
	return out
}

// gHeartbeatRootHash is a digest-sized root_hash for the heartbeat fixtures. The
// specification gives a heartbeat's root_hash no meaning beyond its length, and
// the verifier only checks that.
func gHeartbeatRootHash(a notaryv1.HashAlgorithm, p uint32, lastToSeq int64) (pre, h []byte) {
	pre = cat([]byte("heartbeat"), u32(p), i64(lastToSeq))
	return pre, gSum(a, pre)
}

// ---- signed envelopes -------------------------------------------------------

const (
	rootType = "application/vnd.manetu.notary.root.v1"
	headType = "application/vnd.manetu.notary.head.v1"
)

func mustProto(m proto.Message) []byte {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

type genKey struct {
	name string
	priv *mldsa.PrivateKey
	pub  []byte
	id   string
}

func newGenKey(name string, seed byte) genKey {
	priv := seedKey(seed)
	pub := priv.PublicKey().Bytes()
	return genKey{name: name, priv: priv, pub: pub, id: gKeyID(pub)}
}

func (k genKey) sig(pt string, payload []byte) *notaryv1.Signature {
	sig, err := k.priv.SignDeterministic(gPAE(pt, payload), nil)
	if err != nil {
		panic(err)
	}
	return &notaryv1.Signature{Alg: notaryv1.SignatureAlgorithm_ML_DSA_87, KeyId: k.id, Sig: sig}
}

func envelope(pt string, payload []byte, sigs ...*notaryv1.Signature) []byte {
	return mustProto(&notaryv1.SignedEnvelope{PayloadType: pt, Payload: payload, Signatures: sigs})
}

func fixtureRoot(a notaryv1.HashAlgorithm, keyID string) *notaryv1.SignedRoot {
	from, to := uint64(10), uint64(14)
	_, id := gRootID(a, "batch", 2, from, to)
	return &notaryv1.SignedRoot{
		FormatVersion: 2, HashAlg: a, KeyId: keyID, RootId: id,
		RootHash: gSum(a, []byte("root-hash-fixture")), TreeSize: 3, Partition: 2, PartitionCount: 4,
		FromSeq: from, ToSeq: to, NotaryTsFrom: 1_899_999_999_000, NotaryTsTo: 1_900_000_000_000,
		Retention: &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RETAIN_ALL},
	}
}

func fixtureHeartbeat(a notaryv1.HashAlgorithm, keyID string) *notaryv1.SignedRoot {
	_, id := gRootID(a, "heartbeat", 7, sentinelSeq, sentinelSeq)
	_, h := gHeartbeatRootHash(a, 7, -1)
	return &notaryv1.SignedRoot{
		FormatVersion: 2, HashAlg: a, KeyId: keyID, RootId: id, RootHash: h, TreeSize: 0,
		Partition: 7, PartitionCount: 8, FromSeq: sentinelSeq, ToSeq: sentinelSeq,
		NotaryTsFrom: 1_900_000_000_000, NotaryTsTo: 1_900_000_000_000,
		Retention: &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RELATIVE, Duration: "P6M"},
	}
}

func fixtureHead(a notaryv1.HashAlgorithm, keyID string) *notaryv1.SignedHead {
	r := fixtureRoot(a, keyID)
	return &notaryv1.SignedHead{
		FormatVersion: 2, HashAlg: a, KeyId: keyID, Partition: r.Partition, RootId: r.RootId,
		RootHash: r.RootHash, ToSeq: r.ToSeq, NotaryTsTo: r.NotaryTsTo, HeadTs: r.NotaryTsTo + 60_000,
	}
}

func genEnvelopes() signedEnvelopes {
	a, b := newGenKey("A", 0x07), newGenKey("B", 0x09)
	out := signedEnvelopes{Keys: []pinnedKeyVec{
		{Name: a.name, SPKIHex: hx(mldsa87SPKI(a.pub)), KeyID: a.id},
		{Name: b.name, SPKIHex: hx(mldsa87SPKI(b.pub)), KeyID: b.id},
	}}
	sha384, sha256a := notaryv1.HashAlgorithm_SHA_384, notaryv1.HashAlgorithm_SHA_256

	add := func(name, desc string, pinned []string, accept []string, env []byte, signedPAE []byte, exp envelopeExpect) {
		ev := envelopeVec{Name: name, Description: desc, PinnedKeys: pinned, AcceptTypes: accept, EnvelopeHex: hx(env), Expect: exp}
		if signedPAE != nil {
			ev.SignedPAEHex = hx(signedPAE)
		}
		out.Vectors = append(out.Vectors, ev)
	}
	accept := func(pt, keyID string) envelopeExpect {
		return envelopeExpect{Outcome: "accept", PayloadType: pt, KeyID: keyID}
	}
	reject := func(kind string) envelopeExpect { return envelopeExpect{Outcome: "reject", FailureKind: kind} }
	onlyA, onlyB, both := []string{"A"}, []string{"B"}, []string{"A", "B"}

	// valid
	rootPL := mustProto(fixtureRoot(sha384, a.id))
	add("valid-root-sha384", "a batch root, SHA-384, signed by pinned key A", onlyA, nil,
		envelope(rootType, rootPL, a.sig(rootType, rootPL)), gPAE(rootType, rootPL), accept(rootType, a.id))
	rootPL256 := mustProto(fixtureRoot(sha256a, a.id))
	add("valid-root-sha256", "a batch root using SHA-256, which stays supported", onlyA, nil,
		envelope(rootType, rootPL256, a.sig(rootType, rootPL256)), gPAE(rootType, rootPL256), accept(rootType, a.id))
	hbPL := mustProto(fixtureHeartbeat(sha384, a.id))
	add("valid-heartbeat-root", "a heartbeat root (tree_size 0) of a partition that never sealed a batch: from_seq = to_seq = 2^64-1 (the -1 sentinel)", onlyA, nil,
		envelope(rootType, hbPL, a.sig(rootType, hbPL)), gPAE(rootType, hbPL), accept(rootType, a.id))
	headPL := mustProto(fixtureHead(sha384, a.id))
	headEnv := envelope(headType, headPL, a.sig(headType, headPL))
	add("valid-head-sha384", "a head pointer, SHA-384, signed by pinned key A", onlyA, nil, headEnv, gPAE(headType, headPL), accept(headType, a.id))
	add("valid-head-sha256", "a head pointer, SHA-256", onlyA, nil,
		envelope(headType, mustProto(fixtureHead(sha256a, a.id)), a.sig(headType, mustProto(fixtureHead(sha256a, a.id)))), nil, accept(headType, a.id))
	add("valid-root-two-pinned-keys", "the key is selected by the signature key_id among several pinned keys", both, nil,
		envelope(rootType, rootPL, a.sig(rootType, rootPL)), nil, accept(rootType, a.id))

	// signature algorithm (rules 2 and 3 and 5)
	for _, c := range []struct {
		name, desc string
		alg        notaryv1.SignatureAlgorithm
	}{
		{"reject-sig-alg-unspecified", "signature alg is SIGNATURE_ALGORITHM_UNSPECIFIED even though the signature is genuine", 0},
		{"reject-sig-alg-unknown", "signature alg is an unassigned value (2) that would name a different key type; the algorithm is only ever taken from the pinned key, so a value other than ML_DSA_87 is rejected", 2},
	} {
		s := a.sig(rootType, rootPL)
		s.Alg = c.alg
		add(c.name, c.desc, onlyA, nil, envelope(rootType, rootPL, s), nil, reject("unspecified-enum"))
	}

	// key id binding (rule 4)
	bPL := mustProto(fixtureRoot(sha384, a.id)) // payload names key A ...
	add("reject-payload-key-id-differs", "signed by B (envelope key_id B, signature valid) but the payload names key A: the signed key_id must equal the envelope key_id",
		both, nil, envelope(rootType, bPL, b.sig(rootType, bPL)), nil, reject("key-id-mismatch"))
	relabel := a.sig(rootType, rootPL)
	relabel.KeyId = b.id
	add("reject-envelope-key-id-relabelled", "A's signature relabelled with B's key_id in the envelope: the signature does not verify under B",
		both, nil, envelope(rootType, rootPL, relabel), nil, reject("bad-signature"))
	add("reject-unpinned-key-id", "signed by A but only B is pinned", onlyB, nil,
		envelope(rootType, rootPL, a.sig(rootType, rootPL)), nil, reject("unpinned-key-id"))
	missing := a.sig(rootType, rootPL)
	missing.KeyId = ""
	add("reject-missing-key-id", "the signature carries no key_id", onlyA, nil, envelope(rootType, rootPL, missing), nil, reject("unpinned-key-id"))

	// enums and versions inside the payload (rule 5)
	mutRoot := func(f func(*notaryv1.SignedRoot)) []byte {
		r := fixtureRoot(sha384, a.id)
		f(r)
		pl := mustProto(r)
		return envelope(rootType, pl, a.sig(rootType, pl))
	}
	mutHead := func(f func(*notaryv1.SignedHead)) []byte {
		h := fixtureHead(sha384, a.id)
		f(h)
		pl := mustProto(h)
		return envelope(headType, pl, a.sig(headType, pl))
	}
	add("reject-root-hash-alg-unspecified", "signed root with hash_alg HASH_ALGORITHM_UNSPECIFIED", onlyA, nil,
		mutRoot(func(r *notaryv1.SignedRoot) { r.HashAlg = 0 }), nil, reject("unsupported-hash-alg"))
	add("reject-root-hash-alg-unknown", "signed root with unassigned hash_alg 99", onlyA, nil,
		mutRoot(func(r *notaryv1.SignedRoot) { r.HashAlg = 99 }), nil, reject("unsupported-hash-alg"))
	add("reject-head-hash-alg-unspecified", "signed head with hash_alg HASH_ALGORITHM_UNSPECIFIED", onlyA, nil,
		mutHead(func(h *notaryv1.SignedHead) { h.HashAlg = 0 }), nil, reject("unsupported-hash-alg"))
	add("reject-root-format-version-0", "signed root with format_version 0", onlyA, nil,
		mutRoot(func(r *notaryv1.SignedRoot) { r.FormatVersion = 0 }), nil, reject("unknown-format-version"))
	add("reject-root-format-version-1", "signed root with format_version 1 (the leaf layout without the record id)", onlyA, nil,
		mutRoot(func(r *notaryv1.SignedRoot) { r.FormatVersion = 1 }), nil, reject("unknown-format-version"))
	add("reject-head-format-version-1", "signed head with format_version 1", onlyA, nil,
		mutHead(func(h *notaryv1.SignedHead) { h.FormatVersion = 1 }), nil, reject("unknown-format-version"))
	add("reject-root-format-version-3", "signed root with format_version 3", onlyA, nil,
		mutRoot(func(r *notaryv1.SignedRoot) { r.FormatVersion = 3 }), nil, reject("unknown-format-version"))
	add("reject-head-format-version-3", "signed head with format_version 3", onlyA, nil,
		mutHead(func(h *notaryv1.SignedHead) { h.FormatVersion = 3 }), nil, reject("unknown-format-version"))

	// domain separation
	other := "application/vnd.manetu.notary.other.v1"
	add("reject-unknown-payload-type", "payload_type is neither the root nor the head type", onlyA, nil,
		envelope(other, rootPL, a.sig(other, rootPL)), nil, reject("unknown-payload-type"))
	add("reject-root-presented-as-head", "a valid root envelope where the caller expects only a head", onlyA, []string{headType},
		envelope(rootType, rootPL, a.sig(rootType, rootPL)), nil, reject("unknown-payload-type"))
	add("reject-head-presented-as-root", "a valid head envelope where the caller expects only a root", onlyA, []string{rootType},
		headEnv, nil, reject("unknown-payload-type"))
	add("reject-root-relabelled-as-head", "a root envelope whose payload_type is rewritten to the head type after signing: the PAE binds the type, so the signature fails",
		onlyA, nil, envelope(headType, rootPL, a.sig(rootType, rootPL)), nil, reject("bad-signature"))
	add("reject-head-relabelled-as-root", "a head envelope whose payload_type is rewritten to the root type after signing",
		onlyA, nil, envelope(rootType, headPL, a.sig(headType, headPL)), nil, reject("bad-signature"))

	// tampering
	tampered := append([]byte(nil), rootPL...)
	tampered[len(tampered)-1] ^= 0x01
	add("reject-tampered-payload-byte", "the last payload byte is flipped after signing", onlyA, nil,
		envelope(rootType, tampered, a.sig(rootType, rootPL)), nil, reject("bad-signature"))
	forged := a.sig(rootType, rootPL)
	forged.Sig = append([]byte(nil), forged.Sig...)
	forged.Sig[0] ^= 0x80
	add("reject-tampered-signature-byte", "a signature byte is flipped", onlyA, nil, envelope(rootType, rootPL, forged), nil, reject("bad-signature"))

	// signature count
	add("reject-no-signature", "an envelope with zero signatures", onlyA, nil, envelope(rootType, rootPL), nil, reject("signature-count"))
	add("reject-two-signatures", "an envelope with two valid signatures (by A and B): exactly one is required", both, nil,
		envelope(rootType, rootPL, a.sig(rootType, rootPL), b.sig(rootType, rootPL)), nil, reject("signature-count"))

	// malformed
	add("reject-envelope-not-protobuf", "bytes that do not decode as a SignedEnvelope", onlyA, nil, []byte{0xff}, nil, reject("malformed"))
	bad := []byte{0xff}
	add("reject-signed-payload-not-protobuf", "a genuinely signed payload that does not decode as a SignedRoot", onlyA, nil,
		envelope(rootType, bad, a.sig(rootType, bad)), nil, reject("malformed"))
	return out
}

// ---- bundles ----------------------------------------------------------------

func bundleBytes(b *notaryv1.VerificationBundle) []byte { return mustProto(b) }

func genBundles() []bundleVec {
	const now = int64(2_000_000_000_000)
	const ts = int64(1_900_000_000_000)
	mk := func(alg notaryv1.HashAlgorithm) *evidencetest.Notary { return evidencetest.NewNotary(7, alg) }
	pinned := []string{"A"}
	statuses := func(s ...string) []string { return s }

	var out []bundleVec

	n := mk(notaryv1.HashAlgorithm_SHA_384)
	valid := n.BuildBatch(evidencetest.BatchOpts{Partition: 2, NotaryTs: ts},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 10},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-b", "x"), Offset: 11},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-c", "x"), Offset: 14})
	out = append(out, bundleVec{
		Name: "valid-batch", Description: "three distinct records sealed in one batch: every record verifies",
		PinnedKeys: pinned, TrustedNow: dec(now), BundleHex: hx(bundleBytes(evidencetest.NewBundle(valid))),
		Expect: bundleExpect{ExitCode: 0, SetStatus: "complete", RecordStatuses: statuses("verified", "verified", "verified"), DistinctRecords: 3},
	})

	dup := func(tag2 string) []byte {
		b := n.BuildBatch(evidencetest.BatchOpts{Partition: 1, NotaryTs: ts},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB("dup", "same"), Offset: 5},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB("other", "x"), Offset: 6},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB("dup", tag2), Offset: 7})
		return bundleBytes(evidencetest.NewBundle(b))
	}
	out = append(out, bundleVec{
		Name:        "duplicate-id-same-leaf-hash",
		Description: "record id \"dup\" is sealed at offsets 5 and 7 with byte-identical content (a producer retry): accepted, reported as an informational finding that does not change the exit code; the id counts once",
		PinnedKeys:  pinned, TrustedNow: dec(now), BundleHex: hx(dup("same")),
		Expect: bundleExpect{
			ExitCode: 0, SetStatus: "complete", RecordStatuses: statuses("verified", "verified", "verified"), DistinctRecords: 2,
			Findings: []duplicateFinding{{Kind: "duplicate-id-identical", RecordID: "dup", Offsets: []string{"5", "7"}}},
		},
	})
	out = append(out, bundleVec{
		Name:        "duplicate-id-different-leaf-hash",
		Description: "record id \"dup\" is sealed at offsets 5 and 7 with different content: an anomaly, because one stored record cannot account for both leaves. Both occurrences fail, the unrelated record still verifies, exit code 1",
		PinnedKeys:  pinned, TrustedNow: dec(now), BundleHex: hx(dup("different")),
		Expect: bundleExpect{
			ExitCode: 1, SetStatus: "incomplete", RecordStatuses: statuses("tampered", "verified", "tampered"), DistinctRecords: 2,
			Findings: []duplicateFinding{{Kind: "duplicate-id-conflict", RecordID: "dup", Offsets: []string{"5", "7"}}},
		},
	})

	// mixed hash_alg within one chain: a SHA-384 root followed by a SHA-256 root of the same partition
	n256 := mk(notaryv1.HashAlgorithm_SHA_256)
	first := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-1", "x"), Offset: 1})
	second := n256.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts + 1000, PrevRootID: first.RootID, PrevRootHash: first.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-2", "x"), Offset: 2})
	out = append(out, bundleVec{
		Name:        "mixed-hash-alg-in-chain",
		Description: "two roots of one partition chain, the first SHA-384 and the second SHA-256, each internally valid and correctly signed: hash_alg may not change within a chain, so the bundle fails",
		PinnedKeys:  pinned, TrustedNow: dec(now), BundleHex: hx(bundleBytes(evidencetest.NewBundle(first, second))),
		Expect: bundleExpect{ExitCode: 1, HashAlgMixed: true},
	})

	// Chain rule 4 (offsets) around heartbeats.
	prevOf := func(b *evidencetest.Batch, at int64) evidencetest.BatchOpts {
		return evidencetest.BatchOpts{Partition: 0, NotaryTs: at, PrevRootID: b.RootID, PrevRootHash: b.Root.RootHash}
	}
	genesis := n.BuildHeartbeat(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts}, math.MaxUint64)
	firstBatch := n.BuildBatch(prevOf(genesis, ts+1000),
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-1", "x"), Offset: 0},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-2", "x"), Offset: 1})
	out = append(out, bundleVec{
		Name:        "first-batch-after-never-sealed-heartbeat",
		Description: "a partition that had sealed nothing signed a heartbeat whose from_seq and to_seq are both 2^64-1 (the offset -1), and its first batch, starting at offset 0, chains to it. Rule 4 exempts a root whose predecessor is that heartbeat, so the chain is intact",
		PinnedKeys:  pinned, TrustedNow: dec(now), BundleHex: hx(bundleBytes(evidencetest.NewBundle(genesis, firstBatch))),
		Expect: bundleExpect{ExitCode: 0, SetStatus: "complete", ChainStatus: "ok", RecordStatuses: statuses("verified", "verified"), DistinctRecords: 2},
	})

	sealed := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-1", "x"), Offset: 10},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-2", "x"), Offset: 11})
	okBeat := n.BuildHeartbeat(prevOf(sealed, ts+1000), 11)
	out = append(out, bundleVec{
		Name:        "heartbeat-reasserts-predecessor",
		Description: "a batch ending at offset 11, then a heartbeat with from_seq = to_seq = 11: the heartbeat re-asserts its predecessor's to_seq exactly, so the chain is intact",
		PinnedKeys:  pinned, TrustedNow: dec(now), BundleHex: hx(bundleBytes(evidencetest.NewBundle(sealed, okBeat))),
		Expect: bundleExpect{ExitCode: 0, SetStatus: "complete", ChainStatus: "ok", RecordStatuses: statuses("verified", "verified"), DistinctRecords: 2},
	})
	badBeat := n.BuildHeartbeat(prevOf(sealed, ts+1000), 99)
	out = append(out, bundleVec{
		Name:        "heartbeat-skips-ahead",
		Description: "the same batch followed by a heartbeat with from_seq = to_seq = 99: a heartbeat must re-assert its predecessor's to_seq (11), not advance it, so the chain fails and the bundle is not accepted even though every signature verifies",
		PinnedKeys:  pinned, TrustedNow: dec(now), BundleHex: hx(bundleBytes(evidencetest.NewBundle(sealed, badBeat))),
		Expect: bundleExpect{ExitCode: 1, SetStatus: "incomplete", ChainStatus: "failed", RecordStatuses: statuses("verified", "verified"), DistinctRecords: 2},
	})
	return append(out, genRejectBundles(n, pinned, now, ts)...)
}

// genRejectBundles are bundles an independent verifier must refuse, each broken
// in exactly one way a producer never would break it. Records or roots are
// mutated after (unsigned proof fields) or before (signed root fields) signing
// as the case requires.
func genRejectBundles(n *evidencetest.Notary, pinned []string, now, ts int64) []bundleVec {
	var out []bundleVec
	three := func(partition uint32) *evidencetest.Batch {
		return n.BuildBatch(evidencetest.BatchOpts{Partition: partition, NotaryTs: ts},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 10},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-b", "x"), Offset: 11},
			evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-c", "x"), Offset: 12})
	}
	add := func(name, desc string, b *notaryv1.VerificationBundle, exp bundleExpect) {
		out = append(out, bundleVec{Name: name, Description: desc, PinnedKeys: pinned, TrustedNow: dec(now),
			BundleHex: hx(bundleBytes(b)), Expect: exp})
	}
	// rejected is the verdict for a bundle that fails: exit code 1, incomplete,
	// with the status of each record in bundle order.
	rejected := func(st ...string) bundleExpect {
		return bundleExpect{ExitCode: 1, SetStatus: "incomplete", RecordStatuses: st}
	}
	V, T := "verified", "tampered"

	b := three(2)
	bun := evidencetest.NewBundle(b)
	bun.Records[2].Proof.LeafIndex = 3
	add("leaf-index-equals-tree-size", "the last record's proof claims leaf_index 3 in a signed tree of 3 leaves: a leaf index must be below tree_size, so the record fails", bun, rejected(V, V, T))

	hb := n.BuildHeartbeat(evidencetest.BatchOpts{Partition: 2, NotaryTs: ts}, 11)
	b = three(2)
	bun = evidencetest.NewBundle(hb)
	rec := b.Records[0]
	rec.RootId = hb.RootID
	rec.Proof.AuditPath = nil
	rec.Proof.LeafIndex = 0
	rec.Proof.Offset = 11 // inside the heartbeat's covered range, so only tree_size 0 can fail it
	bun.Records = append(bun.Records, rec)
	add("record-under-heartbeat-root", "a record claims to be proven under a heartbeat root (tree_size 0): a heartbeat holds no leaves, so no record can be proven under one", bun, rejected(T))

	bun = evidencetest.NewBundle(three(2))
	bun.Records[0].Proof.AuditPath = bun.Records[0].Proof.AuditPath[:len(bun.Records[0].Proof.AuditPath)-1]
	add("audit-path-too-short", "a record's audit path is one step shorter than the signed tree_size and leaf_index imply: the path length must match the tree shape exactly", bun, rejected(T, V, V))

	bun = evidencetest.NewBundle(three(2))
	if bun.Records[0].Proof.AuditPath[0].Side == notaryv1.MerkleProof_Step_LEFT {
		bun.Records[0].Proof.AuditPath[0].Side = notaryv1.MerkleProof_Step_RIGHT
	} else {
		bun.Records[0].Proof.AuditPath[0].Side = notaryv1.MerkleProof_Step_LEFT
	}
	add("audit-path-wrong-side", "the first audit-path step names the opposite side from the one leaf_index and tree_size imply: every side is fixed by the leaf's position, so the proof fails", bun, rejected(T, V, V))

	bun = evidencetest.NewBundle(three(2))
	bun.Records[1].Proof.Offset = 99
	add("proof-offset-outside-root-range", "a record's proof offset (99) lies outside the root's signed from_seq..to_seq range (10..12): the record cannot belong to this root", bun, rejected(V, T, V))

	bun = evidencetest.NewBundle(three(2))
	bun.Records[1].Proof.Partition = 3
	add("proof-partition-differs-from-root", "a record's proof names partition 3 but its signed root is for partition 2", bun, rejected(V, T, V))

	bun = evidencetest.NewBundle(three(2))
	bun.Records[1].Proof.NotaryTs++
	add("proof-notary-ts-differs-from-root", "a record's proof notary_ts is one millisecond off the root's signed notary_ts_to", bun, rejected(V, T, V))

	b = three(2)
	bun = evidencetest.NewBundle(b)
	bun.SignedRoots["not-the-root-id"] = bun.SignedRoots[b.RootID]
	delete(bun.SignedRoots, b.RootID)
	for _, r := range bun.Records {
		r.RootId = "not-the-root-id"
	}
	add("root-id-key-differs-from-recomputed-id", "the signed root is filed under a key that is not the id recomputed from its signed kind, partition and range: the key is unsigned, so the mismatch is tampering", bun, rejected(T, T, T))

	genesis := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-0", "x"), Offset: 1})
	forkA := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts + 1000, PrevRootID: genesis.RootID, PrevRootHash: genesis.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 2})
	forkB := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts + 2000, PrevRootID: genesis.RootID, PrevRootHash: genesis.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-b", "x"), Offset: 3})
	add("fork-two-roots-name-the-same-predecessor", "two roots of one partition both name the same predecessor, which is in the bundle: a chain does not fork, so the chain check fails", evidencetest.NewBundle(genesis, forkA, forkB),
		bundleExpect{ExitCode: 1, SetStatus: "incomplete", ChainStatus: "failed", RecordStatuses: []string{"verified", "verified", "verified"}})

	missing := "predecessor-not-in-the-bundle"
	orphanA := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts + 1000, PrevRootID: missing, PrevRootHash: genesis.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 2})
	orphanB := n.BuildBatch(evidencetest.BatchOpts{Partition: 0, NotaryTs: ts + 2000, PrevRootID: missing, PrevRootHash: genesis.Root.RootHash},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-b", "x"), Offset: 3})
	add("fork-predecessor-not-in-bundle", "two roots name the same predecessor and that predecessor is not in the bundle: the fork is visible without it, so the chain check fails", evidencetest.NewBundle(orphanA, orphanB),
		bundleExpect{ExitCode: 1, SetStatus: "incomplete", ChainStatus: "failed", RecordStatuses: []string{"verified", "verified"}})

	badRetention := n.BuildBatch(evidencetest.BatchOpts{Partition: 2, NotaryTs: ts,
		Retention: &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_MODE_UNSPECIFIED}},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 10})
	add("retention-mode-unspecified", "a correctly signed root whose retention policy has an unspecified mode: an unusable policy is never read as retain-all, so the bundle fails", evidencetest.NewBundle(badRetention), rejected(V))

	b = three(2)
	bun = evidencetest.NewBundle(b)
	bun.AnchorRefs[b.RootID] = evidencetest.S3Anchor(notaryv1.HashAlgorithm_SHA_256, b.Envelope,
		fmt.Sprintf("roots/%d/%019d-%s.pb", b.Root.GetPartition(), b.Root.GetNotaryTsTo(), b.RootID))
	add("s3-anchor-digest-alg-differs-from-root", "an S3 anchor whose content digest is a SHA-256 of the genuine envelope, but the root is signed with hash_alg SHA-384: the digest must be taken under the root's own hash_alg, which the unsigned anchor cannot choose", bun, rejected(V, V, V))

	return out
}

// ---- immudb -----------------------------------------------------------------

func gALH(version int, txID uint64, prev []byte, ts int64, nentries int, eh []byte, blTxID uint64, blRoot []byte) (inner, alh []byte) {
	var mid []byte
	if version == 0 {
		mid = u16(uint16(nentries))
	} else {
		mid = cat(u16(0), u32(uint32(nentries))) // no metadata
	}
	inner = gSHA256(cat(i64(ts), u16(uint16(version)), mid, eh, u64(blTxID), blRoot))
	return inner, gSHA256(cat(u64(txID), prev, inner))
}

func gEntryHash(rootID string, value []byte) []byte {
	key := cat([]byte{0}, []byte(rootID))
	vh := gSHA256(cat([]byte{0}, value))
	inner := gSHA256(cat(u16(0), u16(uint16(len(key))), key, vh))
	return gSHA256(cat([]byte{0}, inner))
}

// gHTreeIndex0 folds a transaction of n entries (entry digests pat(32, 10+i))
// and returns the HTree leaf hash of entry 0, its audit path and the root.
func gHTreeIndex0(n int) (leaf0 []byte, siblings [][]byte, root []byte) {
	level := make([][]byte, n)
	for i := range level {
		level[i] = gSHA256(cat([]byte{0}, pat(32, 10+i)))
	}
	leaf0 = level[0]
	for len(level) > 1 {
		siblings = append(siblings, level[1]) // index 0 is always a left child with a right sibling
		var next [][]byte
		for i := 0; i < len(level); i += 2 {
			if i == len(level)-1 {
				next = append(next, level[i])
			} else {
				next = append(next, gSHA256(cat([]byte{1}, level[i], level[i+1])))
			}
		}
		level = next
	}
	return leaf0, siblings, level[0]
}

func genImmudb() ([]alhVec, []entryHashVec, []htreeVec) {
	var alhs []alhVec
	for _, c := range []struct{ version, nentries int }{{0, 1}, {0, 5}, {1, 1}, {1, 3}} {
		prev, eh, blRoot := pat(32, 1), pat(32, 2), pat(32, 3)
		inner, alh := gALH(c.version, 42, prev, 1790000000, c.nentries, eh, 40, blRoot)
		alhs = append(alhs, alhVec{
			Version: c.version, TxID: "42", PrevALH: hx(prev), Ts: "1790000000", NEntries: c.nentries, EH: hx(eh),
			BlTxID: "40", BlRoot: hx(blRoot), InnerHash: hx(inner), ALH: hx(alh),
		})
	}
	var entries []entryHashVec
	for _, c := range []struct {
		id    string
		value []byte
	}{{"-zQqaeeQyfgQqk58lkoWJmFZr91scD9wELSFderD4qI", []byte("envelope-bytes")}, {"N7ab-pCmo6L8kqKgFG5NxiCV-xTOwN4Knakz5mnFi0Y", nil}} {
		entries = append(entries, entryHashVec{RootID: c.id, ValueHex: hx(c.value), EntryHash: hx(gEntryHash(c.id, c.value))})
	}
	var trees []htreeVec
	for _, n := range []int{1, 2, 3, 4, 5, 6, 7} {
		leaf0, sibs, root := gHTreeIndex0(n)
		var proof []string
		for _, s := range sibs {
			proof = append(proof, hx(s))
		}
		trees = append(trees, htreeVec{NEntries: n, EntryHash: hx(leaf0), Proof: proof, EH: hx(root), Valid: true})
	}
	// rejects: the proof must have exactly ceil(log2(nentries)) siblings
	leaf0, sibs, root := gHTreeIndex0(3)
	trees = append(trees,
		htreeVec{NEntries: 3, EntryHash: hx(leaf0), Proof: []string{hx(sibs[0])}, EH: hx(root), Valid: false, Note: "truncated: 3 entries need 2 siblings"},
		htreeVec{NEntries: 3, EntryHash: hx(leaf0), Proof: []string{hx(sibs[0]), hx(sibs[1]), hx(pat(32, 99))}, EH: hx(root), Valid: false, Note: "padded: 3 entries need 2 siblings"},
		htreeVec{NEntries: 1, EntryHash: hx(leaf0), Proof: []string{hx(sibs[0])}, EH: hx(leaf0), Valid: false, Note: "a single-entry transaction has an empty proof"},
	)
	return alhs, entries, trees
}

// ---- retention durations ----------------------------------------------------

func genDurations() []durationVec {
	const (
		s  = int64(1000)
		mi = 60 * s
		h  = 60 * mi
		d  = 24 * h
		w  = 7 * d
		y  = 365 * d
		mo = 2_629_800_000 // 30.4375 days
	)
	ok := func(p string, ms int64) durationVec { return durationVec{P: p, MS: dec(ms)} }
	bad := func(p string) durationVec { return durationVec{P: p, Error: true} }
	return []durationVec{
		ok("P6M", 6*mo), ok("P1Y", y), ok("P12M", 12*mo), ok("P1M", mo), ok("PT1M", mi), ok("P1W", w), ok("P90D", 90*d),
		ok("P1Y1M", y+mo), ok("PT36H", 36*h), ok("P1DT12H30M15S", d+12*h+30*mi+15*s), ok("P0D", 0),
		bad("P1.5Y"), bad("P-1D"), bad("P"), bad("PT"), bad("P1DT"), bad("6M"), bad("P1M1Y"), bad("P1D1Y"),
		bad("P999999999999Y"), bad("p1d"), bad("P١Y"),
	}
}

// ---- encoding and the up-to-date check -------------------------------------

func encodeSpecVectors(v specVectors) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestSpecVectorsUpToDate(t *testing.T) {
	want := encodeSpecVectors(generateSpecVectors())
	if *updateSpecVectors {
		require.NoError(t, os.WriteFile(specVectorsPath, want, 0o600))
	}
	got, err := os.ReadFile(specVectorsPath)
	require.NoError(t, err)
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is stale: regenerate with `go test ./pkg/audit/verify -run TestSpecVectorsUpToDate -update-spec-vectors`", specVectorsPath)
	}
	// the generator must be deterministic
	assert.Equal(t, want, encodeSpecVectors(generateSpecVectors()))
}

// ---- run the verifier against the checked-in vectors ------------------------

func loadSpecVectors(t *testing.T) specVectors {
	t.Helper()
	raw, err := os.ReadFile(specVectorsPath)
	require.NoError(t, err)
	var v specVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func parseAlg(t *testing.T, name string) notaryv1.HashAlgorithm {
	t.Helper()
	n, ok := notaryv1.HashAlgorithm_value[name]
	require.True(t, ok, name)
	return notaryv1.HashAlgorithm(n)
}

func parseI64(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	require.NoError(t, err)
	return n
}

func parseU64(t *testing.T, s string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(s, 10, 64)
	require.NoError(t, err)
	return n
}

func TestSpecVectorsPrimitives(t *testing.T) {
	v := loadSpecVectors(t)

	for _, c := range v.PAE {
		assert.Equal(t, c.PAEHex, hx(PAE(c.PayloadType, unhex(t, c.PayloadHex))), c.Name)
	}

	for _, c := range v.Hash {
		alg := notaryv1.HashAlgorithm(c.HashAlgNum)
		n, lenErr := DigestLen(alg)
		d, digErr := Digest(alg, unhex(t, c.InputHex))
		if !c.Supported {
			assert.Error(t, lenErr, c.HashAlg)
			assert.Error(t, digErr, c.HashAlg)
			assert.False(t, auditcore.SupportedHashAlg(alg), c.HashAlg)
			continue
		}
		require.NoError(t, lenErr)
		require.NoError(t, digErr)
		assert.Equal(t, c.DigestLen, n)
		assert.Equal(t, c.DigestHex, hx(d), c.HashAlg)
	}

	for _, c := range v.KeyID {
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), unhex(t, c.PublicHex))
		require.NoError(t, err)
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), unhex(t, c.SeedHex))
		require.NoError(t, err)
		assert.Equal(t, hx(priv.PublicKey().Bytes()), c.PublicHex)
		der, err := x509.MarshalPKIXPublicKey(pub)
		require.NoError(t, err)
		assert.Equal(t, c.SPKIHex, hx(der))
		id, err := KeyID(pub)
		require.NoError(t, err)
		assert.Equal(t, c.KeyID, id)
	}

	for _, c := range v.PositionedLeaf {
		alg := parseAlg(t, c.HashAlg)
		assert.Equal(t, c.LeafHash, hx(leafHash(t, alg, unhex(t, c.RecordPB))))
		got, err := PositionedLeafHash(alg, c.Partition, parseI64(t, c.Offset), parseU64(t, c.Index), parseI64(t, c.NotaryTs), unhex(t, c.LeafHash), c.ID)
		require.NoError(t, err)
		assert.Equal(t, c.Positioned, hx(got))
	}

	for _, c := range v.MerkleTree {
		alg := parseAlg(t, c.HashAlg)
		leaves := make([][]byte, len(c.Leaves))
		for i, l := range c.Leaves {
			leaves[i] = unhex(t, l)
		}
		for n := 1; n <= len(c.Roots); n++ {
			root, err := auditcore.Root(auditcore.BuildTree(alg, leaves[:n]))
			require.NoError(t, err)
			assert.Equal(t, c.Roots[n-1], hx(root), "%s size %d", c.HashAlg, n)
		}
	}

	for _, c := range v.AuditPath {
		var want []string
		for _, s := range auditcore.ExpectedAuditPathSides(int64(c.LeafIndex), int64(c.TreeSize)) {
			if s == auditcore.SideLeft {
				want = append(want, "LEFT")
			} else {
				want = append(want, "RIGHT")
			}
		}
		assert.Equal(t, c.Sides, want, "size %d index %d", c.TreeSize, c.LeafIndex)
		assert.EqualValues(t, len(c.Sides), auditcore.ExpectedAuditPathLength(int64(c.LeafIndex), int64(c.TreeSize)))
	}

	for _, c := range v.InclusionProof {
		alg := parseAlg(t, c.HashAlg)
		var steps []auditcore.ProofStep
		for _, s := range c.Path {
			side := auditcore.SideRight
			if s.Side == "LEFT" {
				side = auditcore.SideLeft
			}
			steps = append(steps, auditcore.ProofStep{Hash: unhex(t, s.Hash), Side: side})
		}
		assert.True(t, auditcore.VerifyInclusion(alg, unhex(t, c.RootHex), unhex(t, c.LeafData), steps), "size %d index %d", c.TreeSize, c.LeafIndex)
		// a different leaf under the same path must not verify
		assert.False(t, auditcore.VerifyInclusion(alg, unhex(t, c.RootHex), append([]byte{0xee}, unhex(t, c.LeafData)...), steps))
	}

	for _, c := range v.RootID {
		got, err := ComputeRootID(&notaryv1.SignedRoot{
			HashAlg: parseAlg(t, c.HashAlg), TreeSize: uint64(c.TreeSize), Partition: c.Partition,
			FromSeq: parseU64(t, c.FromSeq), ToSeq: parseU64(t, c.ToSeq),
		})
		require.NoError(t, err)
		assert.Equal(t, c.RootID, got, "%s %s", c.HashAlg, c.Kind)
	}
}

func pinnedRing(t *testing.T, keys []pinnedKeyVec, names []string) *Keyring {
	t.Helper()
	var pubs []interface{}
	for _, name := range names {
		for _, k := range keys {
			if k.Name != name {
				continue
			}
			pub, err := x509.ParsePKIXPublicKey(unhex(t, k.SPKIHex))
			require.NoError(t, err)
			pubs = append(pubs, pub)
			id, err := KeyID(pub)
			require.NoError(t, err)
			assert.Equal(t, k.KeyID, id)
		}
	}
	kr, err := NewKeyring(pubs...)
	require.NoError(t, err)
	return kr
}

func TestSpecVectorsSignedEnvelopes(t *testing.T) {
	v := loadSpecVectors(t)
	require.NotEmpty(t, v.SignedEnvelope.Vectors)
	for _, c := range v.SignedEnvelope.Vectors {
		t.Run(c.Name, func(t *testing.T) {
			kr := pinnedRing(t, v.SignedEnvelope.Keys, c.PinnedKeys)
			env := unhex(t, c.EnvelopeHex)
			got, err := VerifyEnvelope(kr, env, c.AcceptTypes...)
			if c.Expect.Outcome == "accept" {
				require.NoError(t, err)
				assert.Equal(t, c.Expect.PayloadType, got.PayloadType)
				assert.Equal(t, c.Expect.KeyID, got.KeyID)
				if c.SignedPAEHex != "" {
					assert.Equal(t, c.SignedPAEHex, hx(PAE(got.PayloadType, got.Payload)))
				}
				if got.Root != nil {
					want, err := ComputeRootID(got.Root)
					require.NoError(t, err)
					assert.Equal(t, want, got.Root.GetRootId())
					assert.Empty(t, checkRootStructure(got.Root))
				}
				return
			}
			require.Error(t, err)
			var ee *EnvelopeError
			require.ErrorAs(t, err, &ee)
			assert.Equal(t, c.Expect.FailureKind, string(ee.Kind), ee.Detail)
		})
	}
}

func TestSpecVectorsBundles(t *testing.T) {
	v := loadSpecVectors(t)
	require.NotEmpty(t, v.Bundle)
	for _, c := range v.Bundle {
		t.Run(c.Name, func(t *testing.T) {
			var b notaryv1.VerificationBundle
			require.NoError(t, proto.Unmarshal(unhex(t, c.BundleHex), &b))
			kr := pinnedRing(t, v.SignedEnvelope.Keys, c.PinnedKeys)
			res, err := VerifyBundle(&b, kr, parseI64(t, c.TrustedNow), Options{})
			require.NoError(t, err)
			assert.Equal(t, c.Expect.ExitCode, res.ExitCode)
			if c.Expect.SetStatus != "" {
				assert.Equal(t, c.Expect.SetStatus, string(res.SetStatus))
			}
			if c.Expect.RecordStatuses != nil {
				var got []string
				for _, r := range res.Records {
					got = append(got, string(r.Status))
				}
				assert.Equal(t, c.Expect.RecordStatuses, got)
			}
			if c.Expect.DistinctRecords != 0 {
				assert.Equal(t, c.Expect.DistinctRecords, res.DistinctRecords)
			}
			assert.Equal(t, c.Expect.HashAlgMixed, res.HashAlgProblem != "")
			if c.Expect.ChainStatus != "" {
				assert.Equal(t, c.Expect.ChainStatus, string(res.ChainStatus))
			}
			var found []duplicateFinding
			for _, d := range res.Duplicates {
				f := duplicateFinding{Kind: "duplicate-id-conflict", RecordID: d.RecordID}
				if d.Identical {
					f.Kind = "duplicate-id-identical"
				}
				for _, p := range d.Positions {
					f.Offsets = append(f.Offsets, dec(p.Offset))
				}
				found = append(found, f)
			}
			assert.Equal(t, c.Expect.Findings, found)
		})
	}
}

func TestSpecVectorsImmudb(t *testing.T) {
	v := loadSpecVectors(t)
	for _, c := range v.ImmudbALH {
		got, err := ComputeImmudbALH(ImmudbALHFields{
			TxID: parseI64(t, c.TxID), PrevALH: unhex(t, c.PrevALH), TS: parseI64(t, c.Ts), Version: int64(c.Version),
			Nentries: int64(c.NEntries), EH: unhex(t, c.EH), BlTxID: parseI64(t, c.BlTxID), BlRoot: unhex(t, c.BlRoot),
		})
		require.NoError(t, err)
		assert.Equal(t, c.ALH, hx(got), "version %d nentries %d", c.Version, c.NEntries)
	}
	for _, c := range v.ImmudbEntryHash {
		got, err := expectedImmudbEntryHash(c.RootID, unhex(t, c.ValueHex))
		require.NoError(t, err)
		assert.Equal(t, c.EntryHash, hx(got))
	}
	for _, c := range v.HTreeIndex0 {
		var proof [][]byte
		for _, p := range c.Proof {
			proof = append(proof, unhex(t, p))
		}
		got := verifyImmudbInclusion(unhex(t, c.EntryHash), proof, int64(c.NEntries), unhex(t, c.EH))
		assert.Equal(t, c.Valid, got, "nentries %d %s", c.NEntries, c.Note)
	}
}

func TestSpecVectorsDurations(t *testing.T) {
	v := loadSpecVectors(t)
	for _, c := range v.DurationMS {
		got, err := auditcore.ParseDuration(c.P)
		if c.Error {
			assert.Error(t, err, c.P)
			continue
		}
		require.NoError(t, err, c.P)
		assert.Equal(t, c.MS, dec(got), c.P)
	}
}
