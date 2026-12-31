//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// These tests check the primitives and complete bundles produced by Manetu's
// producer, so a divergence between this verifier and the producer fails the
// build. The vectors and bundles are SYNTHETIC: the notary key is derived from a
// published seed and the immudb key is generated per run; see the README.md
// next to each.

const (
	goldenVectors   = "testdata/backend-golden/vectors.json"
	goldenBundleDir = "../../../cmd/mpe/subcommands/audit/bundle/testdata/backend-golden"
)

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func goldenAlg(t *testing.T, name string) notaryv1.HashAlgorithm {
	t.Helper()
	v, ok := notaryv1.HashAlgorithm_value[name]
	require.True(t, ok, "unknown hash_alg %q", name)
	return notaryv1.HashAlgorithm(v)
}

type goldenVectorFile struct {
	PAE []struct {
		Name        string `json:"name"`
		PayloadType string `json:"payload_type"`
		Payload     string `json:"payload_b64"`
		PAEB64      string `json:"pae_b64"`
	} `json:"pae"`
	LeafHash []struct {
		HashAlg  string `json:"hash_alg"`
		RecordPB string `json:"record_pb_b64"`
		LeafHash string `json:"leaf_hash_b64"`
	} `json:"leaf_hash"`
	PositionedLeaf []struct {
		HashAlg     string `json:"hash_alg"`
		Partition   uint32 `json:"partition"`
		Offset      int64  `json:"offset"`
		Index       uint64 `json:"index"`
		NotaryTs    int64  `json:"notary_ts"`
		ID          string `json:"id"`
		ContentHash string `json:"content_hash_b64"`
		PreimageHex string `json:"preimage_hex"`
		LeafHash    string `json:"leaf_hash_b64"`
	} `json:"positioned_leaf"`
	MerkleTrees []struct {
		HashAlg   string   `json:"hash_alg"`
		LeafCount int      `json:"leaf_count"`
		Leaves    []string `json:"leaves_b64"`
		Root      string   `json:"root_b64"`
	} `json:"merkle_trees"`
	RootID []struct {
		HashAlg   string `json:"hash_alg"`
		Partition uint32 `json:"partition"`
		FromSeq   uint64 `json:"from_seq"`
		ToSeq     uint64 `json:"to_seq"`
		TreeSize  uint64 `json:"tree_size"`
		RootID    string `json:"root_id"`
	} `json:"root_id"`
	SignedRoot struct {
		HashAlg        string `json:"hash_alg"`
		KeyID          string `json:"key_id"`
		RootID         string `json:"root_id"`
		RootHash       string `json:"root_hash_b64"`
		TreeSize       uint64 `json:"tree_size"`
		Partition      uint32 `json:"partition"`
		PartitionCount uint32 `json:"partition_count"`
		FromSeq        uint64 `json:"from_seq"`
		ToSeq          uint64 `json:"to_seq"`
		NotaryTsFrom   int64  `json:"notary_ts_from"`
		NotaryTsTo     int64  `json:"notary_ts_to"`
		Payload        string `json:"payload_b64"`
	} `json:"signed_root"`
	Envelope struct {
		PayloadType string `json:"payload_type"`
		KeyID       string `json:"key_id"`
		Payload     string `json:"payload_b64"`
		Signature   string `json:"signature_b64"`
		Envelope    string `json:"envelope_b64"`
	} `json:"envelope"`
	SignedHead struct {
		Head struct {
			HashAlg    string `json:"hash_alg"`
			KeyID      string `json:"key_id"`
			Partition  uint32 `json:"partition"`
			RootID     string `json:"root_id"`
			RootHash   string `json:"root_hash_b64"`
			ToSeq      uint64 `json:"to_seq"`
			NotaryTsTo int64  `json:"notary_ts_to"`
			HeadTs     int64  `json:"head_ts"`
		} `json:"head"`
		PayloadType string `json:"payload_type"`
		Payload     string `json:"payload_b64"`
		Envelope    string `json:"envelope_b64"`
	} `json:"signed_head"`
	S3 []struct {
		HashAlg  string `json:"hash_alg"`
		Envelope string `json:"envelope_b64"`
		Digest   string `json:"content_digest_b64"`
	} `json:"s3_content_digest"`
	ImmudbEntry struct {
		Key       string `json:"key_utf8"`
		Envelope  string `json:"value_envelope_b64"`
		EntryHash string `json:"entry_hash_b64"`
	} `json:"immudb_entry"`
	ImmudbALH struct {
		TxID    int64  `json:"tx_id"`
		PrevALH string `json:"prev_alh_b64"`
		TS      int64  `json:"ts"`
		Version int64  `json:"version"`
		N       int64  `json:"nentries"`
		EH      string `json:"eH_b64"`
		BlTxID  int64  `json:"bl_tx_id"`
		BlRoot  string `json:"bl_root_b64"`
		ALH     string `json:"alh_b64"`
	} `json:"immudb_alh"`
	ImmudbState struct {
		Database  string `json:"database"`
		TxID      int64  `json:"tx_id"`
		TxHash    string `json:"tx_hash_b64"`
		Payload   string `json:"payload_b64"`
		Signature string `json:"signature_b64"`
	} `json:"immudb_state"`
}

func loadGoldenVectors(t *testing.T) goldenVectorFile {
	t.Helper()
	raw, err := os.ReadFile(goldenVectors)
	require.NoError(t, err)
	var v goldenVectorFile
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

// requireGoldenKeyParses fails the test if the checked-in notary key in dir is
// not one this verifier accepts (ML-DSA-87), so a regressed or stale fixture
// fails loudly instead of letting the backend-agreement tests pass vacuously.
func requireGoldenKeyParses(t *testing.T, dir string) {
	t.Helper()
	pemBytes, err := os.ReadFile(filepath.Join(dir, "notary-public-key.pem"))
	require.NoError(t, err)
	_, err = ParsePublicKey(string(pemBytes))
	require.NoError(t, err, "backend-golden notary key must be an ML-DSA-87 key")
}

func goldenKey(t *testing.T, file string) interface{} {
	t.Helper()
	pemBytes, err := os.ReadFile(filepath.Join(goldenBundleDir, file))
	require.NoError(t, err)
	k, err := ParsePublicKey(string(pemBytes))
	require.NoError(t, err)
	return k
}

func TestBackendGoldenPrimitiveVectors(t *testing.T) {
	requireGoldenKeyParses(t, goldenBundleDir)
	t.Parallel()
	v := loadGoldenVectors(t)

	t.Run("pae", func(t *testing.T) {
		require.NotEmpty(t, v.PAE)
		for _, c := range v.PAE {
			require.Equal(t, b64(t, c.PAEB64), PAE(c.PayloadType, b64(t, c.Payload)), c.Name)
		}
	})

	t.Run("leaf_hash", func(t *testing.T) {
		require.NotEmpty(t, v.LeafHash)
		for _, c := range v.LeafHash {
			require.Equal(t, b64(t, c.LeafHash), leafHash(t, goldenAlg(t, c.HashAlg), b64(t, c.RecordPB)))
		}
	})

	t.Run("positioned_leaf", func(t *testing.T) {
		require.NotEmpty(t, v.PositionedLeaf)
		for _, c := range v.PositionedLeaf {
			alg := goldenAlg(t, c.HashAlg)
			got, err := PositionedLeafHash(alg, c.Partition, c.Offset, c.Index, c.NotaryTs, b64(t, c.ContentHash), c.ID)
			require.NoError(t, err)
			require.Equal(t, b64(t, c.LeafHash), got)
			// The explicit preimage layout, independent of the helper above.
			want, err := hex.DecodeString(c.PreimageHex)
			require.NoError(t, err)
			wantHash, err := Digest(alg, want)
			require.NoError(t, err)
			require.Equal(t, b64(t, c.LeafHash), wantHash)
		}
	})

	t.Run("merkle_trees", func(t *testing.T) {
		require.NotEmpty(t, v.MerkleTrees)
		for _, c := range v.MerkleTrees {
			leaves := make([][]byte, len(c.Leaves))
			for i, l := range c.Leaves {
				leaves[i] = b64(t, l)
			}
			require.Len(t, leaves, c.LeafCount)
			root, err := auditcore.Root(auditcore.BuildTree(goldenAlg(t, c.HashAlg), leaves))
			require.NoError(t, err)
			require.Equal(t, b64(t, c.Root), root, "%s with %d leaves", c.HashAlg, c.LeafCount)
		}
	})

	t.Run("root_id", func(t *testing.T) {
		require.NotEmpty(t, v.RootID)
		for _, c := range v.RootID {
			got, err := ComputeRootID(&notaryv1.SignedRoot{
				HashAlg: goldenAlg(t, c.HashAlg), Partition: c.Partition,
				FromSeq: c.FromSeq, ToSeq: c.ToSeq, TreeSize: c.TreeSize,
			})
			require.NoError(t, err)
			require.Equal(t, c.RootID, got)
		}
	})

	t.Run("signed_root_payload_decodes_to_the_listed_fields", func(t *testing.T) {
		sr := v.SignedRoot
		var root notaryv1.SignedRoot
		require.NoError(t, proto.Unmarshal(b64(t, sr.Payload), &root))
		require.Equal(t, goldenAlg(t, sr.HashAlg), root.GetHashAlg())
		require.Equal(t, sr.KeyID, root.GetKeyId())
		require.Equal(t, sr.RootID, root.GetRootId())
		require.Equal(t, b64(t, sr.RootHash), root.GetRootHash())
		require.Equal(t, sr.TreeSize, root.GetTreeSize())
		require.Equal(t, sr.Partition, root.GetPartition())
		require.Equal(t, sr.PartitionCount, root.GetPartitionCount())
		require.Equal(t, sr.FromSeq, root.GetFromSeq())
		require.Equal(t, sr.ToSeq, root.GetToSeq())
		require.Equal(t, sr.NotaryTsFrom, root.GetNotaryTsFrom())
		require.Equal(t, sr.NotaryTsTo, root.GetNotaryTsTo())
		require.Equal(t, notaryv1.RetentionPolicy_RETAIN_ALL, root.GetRetention().GetMode())
		// The root id is the recomputed one.
		id, err := ComputeRootID(&root)
		require.NoError(t, err)
		require.Equal(t, sr.RootID, id)
		// Re-serializing the decoded message is not required to reproduce the
		// payload bytes (that is why they are carried verbatim); the signed bytes
		// are what the envelope vector carries.
		require.Equal(t, b64(t, sr.Payload), b64(t, v.Envelope.Payload))
	})

	t.Run("envelope_verifies_under_the_notary_key", func(t *testing.T) {
		kr, err := NewKeyring(goldenKey(t, "notary-public-key.pem"))
		require.NoError(t, err)
		e := v.Envelope
		got, err := VerifyEnvelope(kr, b64(t, e.Envelope), e.PayloadType)
		require.NoError(t, err)
		require.Equal(t, e.KeyID, got.KeyID)
		require.Equal(t, v.SignedRoot.RootID, got.Root.GetRootId())

		// The envelope carries exactly the vector's payload type, payload and signature.
		var env notaryv1.SignedEnvelope
		require.NoError(t, proto.Unmarshal(b64(t, e.Envelope), &env))
		require.Equal(t, e.PayloadType, env.GetPayloadType())
		require.Equal(t, b64(t, e.Payload), env.GetPayload())
		require.Len(t, env.GetSignatures(), 1)
		require.Equal(t, b64(t, e.Signature), env.GetSignatures()[0].GetSig())
		require.True(t, VerifySignature(goldenKey(t, "notary-public-key.pem"), PAE(e.PayloadType, b64(t, e.Payload)), b64(t, e.Signature)))
	})

	t.Run("signed_head_verifies_and_is_not_a_root", func(t *testing.T) {
		kr, err := NewKeyring(goldenKey(t, "notary-public-key.pem"))
		require.NoError(t, err)
		h := v.SignedHead
		got, err := VerifyEnvelope(kr, b64(t, h.Envelope), HeadPayloadType)
		require.NoError(t, err)
		require.Equal(t, h.Head.RootID, got.Head.GetRootId())
		require.Equal(t, h.Head.Partition, got.Head.GetPartition())
		require.Equal(t, b64(t, h.Head.RootHash), got.Head.GetRootHash())
		require.Equal(t, h.Head.ToSeq, got.Head.GetToSeq())
		require.Equal(t, h.Head.NotaryTsTo, got.Head.GetNotaryTsTo())
		require.Equal(t, h.Head.HeadTs, got.Head.GetHeadTs())
		require.Equal(t, goldenAlg(t, h.Head.HashAlg), got.Head.GetHashAlg())
		require.Equal(t, h.Head.KeyID, got.Head.GetKeyId())
		require.Equal(t, h.PayloadType, HeadPayloadType)
		// Domain separation: a head cannot be accepted where a root is required.
		_, err = VerifyEnvelope(kr, b64(t, h.Envelope), RootPayloadType)
		require.Error(t, err)
	})

	t.Run("s3_content_digest", func(t *testing.T) {
		require.NotEmpty(t, v.S3)
		for _, c := range v.S3 {
			got, err := ExpectedS3ContentDigest(goldenAlg(t, c.HashAlg), b64(t, c.Envelope))
			require.NoError(t, err)
			require.Equal(t, b64(t, c.Digest), got)
		}
	})

	t.Run("immudb_entry", func(t *testing.T) {
		e := v.ImmudbEntry
		got, err := expectedImmudbEntryHash(e.Key, b64(t, e.Envelope))
		require.NoError(t, err)
		require.Equal(t, b64(t, e.EntryHash), got)
		require.True(t, verifyImmudbEntryHash(b64(t, e.EntryHash), e.Key, b64(t, e.Envelope)))
	})

	t.Run("immudb_alh", func(t *testing.T) {
		a := v.ImmudbALH
		got, err := ComputeImmudbALH(ImmudbALHFields{
			TxID: a.TxID, PrevALH: b64(t, a.PrevALH), TS: a.TS, Version: a.Version, Nentries: a.N,
			EH: b64(t, a.EH), BlTxID: a.BlTxID, BlRoot: b64(t, a.BlRoot),
		})
		require.NoError(t, err)
		require.Equal(t, b64(t, a.ALH), got)
	})

	t.Run("immudb_state", func(t *testing.T) {
		s := v.ImmudbState
		payload, err := buildImmudbStatePayload(s.Database, s.TxID, b64(t, s.TxHash))
		require.NoError(t, err)
		require.True(t, bytes.Equal(b64(t, s.Payload), payload))
		require.True(t, verifyImmudbState(s.Database, s.TxID, b64(t, s.TxHash), b64(t, s.Signature), goldenKey(t, "immudb-public-key.pem")))
		require.False(t, verifyImmudbState(s.Database+"x", s.TxID, b64(t, s.TxHash), b64(t, s.Signature), goldenKey(t, "immudb-public-key.pem")))
	})
}

type goldenExpected struct {
	TrustedNow int64 `json:"trusted_now"`
	Cases      map[string]struct {
		Args     []string `json:"args"`
		ExitCode int      `json:"exit_code"`
	} `json:"cases"`
}

// TestBackendGoldenBundlesThroughTheLibrary runs every reference bundle through
// VerifyBundle and checks the exit code recorded for it. (The CLI
// test in cmd/mpe/subcommands/audit/bundle also compares the verdict lines.)
func TestBackendGoldenBundlesThroughTheLibrary(t *testing.T) {
	requireGoldenKeyParses(t, goldenBundleDir)
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(goldenBundleDir, "expected.json"))
	require.NoError(t, err)
	var exp goldenExpected
	require.NoError(t, json.Unmarshal(raw, &exp))
	require.NotEmpty(t, exp.Cases)

	for name, c := range exp.Cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var opts Options
			keys := []interface{}{goldenKey(t, "notary-public-key.pem")}
			for i := 0; i < len(c.Args); i++ {
				switch c.Args[i] {
				case "--immudb-public-key":
					opts.ImmudbPublicKey = goldenKey(t, c.Args[i+1])
					i++
				case "--require-anchor":
					opts.RequireAnchor = RequireAnchor{Immudb: c.Args[i+1] == "immudb", S3: c.Args[i+1] == "s3"}
					i++
				case "--accept-s3-consistency-only":
					opts.AcceptS3ConsistencyOnly = true
				case "--require-chain":
					opts.RequireChain = true
				case "--public-key":
					// An extra pinned key (a keyring), as repeating the flag does on the CLI.
					keys = append(keys, goldenKey(t, c.Args[i+1]))
					i++
				default:
					t.Fatalf("unsupported golden argument %q", c.Args[i])
				}
			}
			kr, err := NewKeyring(keys...)
			require.NoError(t, err)
			data, err := os.ReadFile(filepath.Join(goldenBundleDir, name, "bundle.mpeb"))
			require.NoError(t, err)
			b, err := DecodeBundle(data)
			require.NoError(t, err)
			res, err := VerifyBundle(b, kr, exp.TrustedNow, opts)
			require.NoError(t, err)
			require.Equal(t, c.ExitCode, res.ExitCode, "case %s", name)
		})
	}
}
