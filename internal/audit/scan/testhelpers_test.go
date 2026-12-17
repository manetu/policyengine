//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	"github.com/manetu/policyengine/internal/audit/evidencetest"
	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

type testKeyPair struct {
	pub  *mldsa.PublicKey
	priv *mldsa.PrivateKey
	n    *evidencetest.Notary
	alg  notaryv1.HashAlgorithm
	ring *verify.Keyring
}

// testKeys registers every generated key pair by key id, so the fake anchor can
// sign the head a fixture implies with the key that signed the root it names
// (the notary signs roots and heads with the same key).
var testKeys sync.Map // key id -> testKeyPair

var seedCounter atomic.Uint32

// genTestKeyPair returns a fresh notary key hashing with the default algorithm,
// SHA-384.
func genTestKeyPair(t *testing.T) testKeyPair {
	t.Helper()
	return genTestKeyPairAlg(t, notaryv1.HashAlgorithm_SHA_384)
}

// genTestKeyPairAlg is genTestKeyPair for a notary that hashes with alg.
func genTestKeyPairAlg(t *testing.T, alg notaryv1.HashAlgorithm) testKeyPair {
	t.Helper()
	n := evidencetest.NewNotary(byte(seedCounter.Add(1)), alg)
	ring, err := verify.NewKeyring(n.Pub)
	require.NoError(t, err)
	kp := testKeyPair{pub: n.Pub, priv: n.Priv, n: n, alg: alg, ring: ring}
	testKeys.Store(n.KeyID, kp)
	return kp
}

func (kp testKeyPair) keyID() string { return kp.n.KeyID }

// digest hashes b under the notary's algorithm.
func (kp testKeyPair) digest(b []byte) []byte {
	d, err := auditcore.Digest(kp.alg, b)
	if err != nil {
		panic(err)
	}
	return d
}

// placeholder is a digest-sized stand-in for a root hash that no test recomputes.
func (kp testKeyPair) placeholder() []byte { return kp.digest([]byte("placeholder")) }

// rootFixture is an unsigned, editable SignedRoot plus the key that signs it.
// rootAs gives it the id it is listed under and signs it.
type rootFixture struct {
	kp   testKeyPair
	root *notaryv1.SignedRoot
}

func (f rootFixture) hash() []byte { return f.root.RootHash }

// rootAs signs a copy of f under id (the signed root_id is the id the root is
// listed under).
func rootAs(id string, f rootFixture) EnumeratedRoot {
	r := proto.Clone(f.root).(*notaryv1.SignedRoot)
	r.RootId = id
	return f.kp.signRoot(r)
}

// signRoot signs r as a whole (filling format_version, hash_alg and key_id when
// unset) and returns it as an anchored root listed under its own root_id.
func (kp testKeyPair) signRoot(r *notaryv1.SignedRoot) EnumeratedRoot {
	env := kp.n.SignRoot(r)
	return decodeRootEnvelope(r.RootId, env)
}

// resigned returns a copy of root with mutate applied to its decoded payload,
// re-signed by kp, so only the mutation is wrong.
func resigned(kp testKeyPair, root EnumeratedRoot, mutate func(*notaryv1.SignedRoot)) EnumeratedRoot {
	r := proto.Clone(root.Root).(*notaryv1.SignedRoot)
	mutate(r)
	out := kp.signRoot(r)
	out.RootID = root.RootID
	out.KeyTS, out.HasKeyTS, out.Key, out.VersionID = root.KeyTS, root.HasKeyTS, root.Key, root.VersionID
	return out
}

// editedUnsigned returns a copy of root whose payload was edited AFTER signing:
// the envelope still carries the old signature, so it fails verification.
func editedUnsigned(root EnumeratedRoot, mutate func(*notaryv1.SignedRoot)) EnumeratedRoot {
	var env notaryv1.SignedEnvelope
	if err := proto.Unmarshal(root.Envelope, &env); err != nil {
		panic(err)
	}
	r := proto.Clone(root.Root).(*notaryv1.SignedRoot)
	mutate(r)
	pb, err := proto.Marshal(r)
	if err != nil {
		panic(err)
	}
	env.Payload = pb
	b, err := proto.Marshal(&env)
	if err != nil {
		panic(err)
	}
	out := root
	out.Envelope, out.Root = b, r
	return out
}

// withEnvelope returns root with its envelope edited by mutate (the decoded Root
// is unchanged), for tampered-signature and relabelled-key cases.
func withEnvelope(root EnumeratedRoot, mutate func(*notaryv1.SignedEnvelope)) EnumeratedRoot {
	var env notaryv1.SignedEnvelope
	if err := proto.Unmarshal(root.Envelope, &env); err != nil {
		panic(err)
	}
	mutate(&env)
	b, err := proto.Marshal(&env)
	if err != nil {
		panic(err)
	}
	root.Envelope = b
	return root
}

// buildSignedRoot builds the fixture of a root covering exactly one batch (or a
// heartbeat, when treeSize == 0) for a single partition. notaryTs is used for
// both notary_ts_from and notary_ts_to (every root this codebase writes seals
// atomically).
func buildSignedRoot(t *testing.T, kp testKeyPair, rootHash []byte, partition, partitionCount, treeSize int, fromSeq, toSeq, notaryTs int64, prevRootID string, prevRootHash []byte) rootFixture {
	t.Helper()
	return rootFixture{kp: kp, root: &notaryv1.SignedRoot{
		FormatVersion: 2, HashAlg: kp.alg, KeyId: kp.keyID(),
		RootHash: rootHash, TreeSize: uint64(treeSize),
		Partition: uint32(partition), PartitionCount: uint32(partitionCount),
		FromSeq: uint64(fromSeq), ToSeq: uint64(toSeq),
		PrevRootId: prevRootID, PrevRootHash: prevRootHash,
		NotaryTsFrom: notaryTs, NotaryTsTo: notaryTs,
		Retention: &notaryv1.RetentionPolicy{Mode: notaryv1.RetentionPolicy_RETAIN_ALL},
	}}
}

// testBatch is tree_size leaves for one batch (content hashes derived
// deterministically from an index), the positioned Merkle tree over them, and a
// root fixture covering them -- everything a step-7 density recompute needs to
// agree with.
type testBatch struct {
	root        rootFixture
	leaves      []LeafRow
	contentHash map[int64][]byte // leaf_index -> raw content hash (digest of the record_pb)
}

func buildBatch(t *testing.T, kp testKeyPair, partition, partitionCount int, fromSeq int64, n int, notaryTs int64, prevRootID string, prevRootHash []byte) testBatch {
	t.Helper()
	return buildBatchLabeled(t, kp, partition, partitionCount, fromSeq, n, notaryTs, prevRootID, prevRootHash, nil)
}

// buildBatchLabeled is buildBatch where labels[i], when present, is the id the
// notary SEALS leaf i under (it is hashed into the signed leaf and served in /leaves),
// while the record content stays that of the leaf's natural id. It models a producer
// that genuinely seals one id at several positions with different content: a validly
// signed anomaly, as opposed to a served id edited after signing (which now breaks
// the signed root; see TestScanRelabelledLeafAfterSealingIsBatchDensity).
func buildBatchLabeled(t *testing.T, kp testKeyPair, partition, partitionCount int, fromSeq int64, n int, notaryTs int64, prevRootID string, prevRootHash []byte, labels map[int]string) testBatch {
	t.Helper()
	leafHashes := make([][]byte, n)
	contentHashes := make(map[int64][]byte, n)
	leaves := make([]LeafRow, n)
	for i := 0; i < n; i++ {
		id := idFor(partition, fromSeq+int64(i))
		content := kp.digest(recordPBFor(id))
		if label, ok := labels[i]; ok {
			id = label
		}
		contentHashes[int64(i)] = content
		lh, err := verify.PositionedLeafHash(kp.alg, uint32(partition), fromSeq+int64(i), uint64(i), notaryTs, content, id)
		require.NoError(t, err)
		leafHashes[i] = lh
		leaves[i] = LeafRow{ID: id, Seq: fromSeq + int64(i), LeafIndex: int64(i), LeafHashB64: auditcore.B64URLEncode(content)}
	}
	tree := auditcore.BuildTree(kp.alg, leafHashes)
	rootBytes, err := auditcore.Root(tree)
	require.NoError(t, err)
	root := buildSignedRoot(t, kp, rootBytes, partition, partitionCount, n, fromSeq, fromSeq+int64(n)-1, notaryTs, prevRootID, prevRootHash)
	return testBatch{root: root, leaves: leaves, contentHash: contentHashes}
}

func idFor(partition int, seq int64) string {
	return "rec-" + auditcore.B64URLEncode([]byte{byte(partition)}) + "-" + auditcore.B64URLEncode([]byte{byte(seq)})
}

// recordPBFor is the fixture serialized AccessRecord for a record id: the
// content hash buildBatch seals for the id is the digest of exactly these bytes,
// so the fake notary can serve them as the stored record_pb_gz and the scan's
// content check passes for an untampered record.
func recordPBFor(id string) []byte {
	return evidencetest.RecordPB(id, "fixture")
}

// signedHead builds the anchored head for h, signed by kp. Zero fields default
// as the notary would write them: head_ts = notary_ts_to, the notary's hash
// algorithm and a placeholder root hash. mutate, when given, edits the decoded
// head BEFORE signing (so only that edit is wrong).
func (kp testKeyPair) signedHead(partition int, h AnchorPointer, mutate ...func(*notaryv1.SignedHead)) *AnchorPointer {
	return headFromEnvelope(partition, kp.n.SignHead(kp.headProto(partition, h, mutate...)))
}

// signHeadRaw signs sh exactly as given: unlike the notary's SignHead it fills no
// defaults, so a test can sign a head with a field deliberately unspecified.
func (kp testKeyPair) signHeadRaw(sh *notaryv1.SignedHead) []byte {
	return kp.n.Envelope(verify.HeadPayloadType, mustMarshal(sh))
}

// headProto is the SignedHead for h (see signedHead), before signing.
func (kp testKeyPair) headProto(partition int, h AnchorPointer, mutate ...func(*notaryv1.SignedHead)) *notaryv1.SignedHead {
	if h.HeadTs == 0 {
		h.HeadTs = h.NotaryTsTo
	}
	if len(h.RootHash) == 0 {
		h.RootHash = kp.placeholder()
	}
	sh := &notaryv1.SignedHead{
		FormatVersion: 2, HashAlg: kp.alg, KeyId: kp.keyID(), Partition: uint32(partition),
		RootId: h.RootID, RootHash: h.RootHash, ToSeq: uint64(h.ToSeq), NotaryTsTo: h.NotaryTsTo, HeadTs: h.HeadTs,
	}
	for _, m := range mutate {
		m(sh)
	}
	return sh
}

// headFromEnvelope is the AnchorPointer the structural parser returns for env.
func headFromEnvelope(partition int, env []byte) *AnchorPointer {
	h, err := parseSignedHead(partition, "test", env)
	if err != nil {
		panic(err)
	}
	return h
}

// unsignedHeadEnvelope serializes sh as a head envelope with NO signature.
func unsignedHeadEnvelope(sh *notaryv1.SignedHead) []byte {
	pb, err := proto.Marshal(sh)
	if err != nil {
		panic(err)
	}
	b, err := proto.Marshal(&notaryv1.SignedEnvelope{PayloadType: verify.HeadPayloadType, Payload: pb})
	if err != nil {
		panic(err)
	}
	return b
}

// gzipB64 returns b gzipped and standard-base64 encoded -- the stored
// record_pb_gz format.
func gzipB64(t *testing.T, b []byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write(b)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// headAuthCtx returns a context carrying the head authenticity decision a real
// Scan hands the anchor client (headAuthDetail), for a config that pins kp and
// whose trusted clock is well past any test head, so only the signature and the
// back-dating check can reject one. Use headAuthCtxAt to control the clock.
func headAuthCtx(kp testKeyPair) context.Context {
	return headAuthCtxAt(context.Background(), kp, 1<<60)
}

// headAuthCtxAt is headAuthCtx over base, with an explicit trusted clock (ms).
func headAuthCtxAt(base context.Context, kp testKeyPair, trustedNowMs int64) context.Context {
	cfg := Config{NotaryPubKey: kp.ring, TrustedNowMs: trustedNowMs}
	return withHeadAuth(base, func(h *AnchorPointer) string { return headAuthDetail(cfg, h) })
}

// enumerateAll drains an anchor's EnumerateRootsInWindow stream into a slice.
func enumerateAll(a AnchorClient, ctx context.Context, partition int, fromTS, toTS int64) ([]EnumeratedRoot, error) {
	it, err := a.EnumerateRootsInWindow(ctx, partition, fromTS, toTS)
	if err != nil {
		return nil, err
	}
	return CollectRoots(ctx, it)
}

// indexRootIDs drains the discovery-index cursor into root-ids.
func indexRootIDs(ctx context.Context, c *ImmudbClient, partition int, fromTS, toTS int64) ([]string, error) {
	cur := c.newIndexCursor(partition, fromTS, toTS)
	var ids []string
	for {
		row, ok, err := cur.next(ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			return ids, nil
		}
		ids = append(ids, row.rootID)
	}
}

// mustRing pins key in a verify.Keyring, which verify.VerifyBundle requires.
func mustRing(t *testing.T, key interface{}) *verify.Keyring {
	t.Helper()
	ring, err := verify.NewKeyring(key)
	require.NoError(t, err)
	return ring
}

// useRealRootIDs renames the roots of partition 0 to the ids a notary derives
// (verify.ComputeRootID), re-signing each and carrying their leaves and the
// predecessor links over, so a counter-example built from them passes the
// offline verifier's root-id check. It returns the new ids in chain order.
func useRealRootIDs(t *testing.T, kp testKeyPair, anchor *fakeAnchorClient, ns *fakeNotaryServer) []string {
	t.Helper()
	renamed := map[string]string{}
	var ids []string
	for i, r := range anchor.windows[0] {
		old := r.RootID
		nr := resigned(kp, r, func(x *notaryv1.SignedRoot) {
			x.PrevRootId = renamed[x.PrevRootId]
			id, err := verify.ComputeRootID(x)
			require.NoError(t, err)
			x.RootId = id
		})
		nr.RootID = nr.Root.GetRootId()
		renamed[old] = nr.RootID
		ns.leaves[nr.RootID] = ns.leaves[old]
		anchor.windows[0][i] = nr
		ids = append(ids, nr.RootID)
	}
	if h := anchor.heads[0]; h != nil {
		h.RootID = renamed[h.RootID]
	}
	return ids
}
