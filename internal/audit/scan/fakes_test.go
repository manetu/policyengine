//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// fakeAnchorClient is an in-memory AnchorClient, so scan-algorithm tests
// don't need a real S3/immudb backend.
type fakeAnchorClient struct {
	tier    string
	heads   map[int]*AnchorPointer
	windows map[int][]EnumeratedRoot // partition -> every root ever anchored, ascending by notary_ts_to
	// proofOverride, keyed by root-id, lets a test force VerifyAnchorProof to
	// fail for a specific root; absent means OK.
	proofOverride map[string]AnchorProofResult
	enumerateErr  map[int]error
	// extraRoots are signed roots FetchRoot can serve that are not part of
	// any enumerated window (e.g. a head root outside the scanned window).
	extraRoots map[string]EnumeratedRoot
	// indexHidden lists root-ids the simulated (untrusted) discovery index
	// does not list: they vanish from enumeration and from
	// FirstRootAtOrAfter, but FetchRoot (the verified store) still serves them.
	indexHidden map[string]bool
	// indexForce makes FirstRootAtOrAfter return this root for a partition,
	// simulating a forged index row.
	indexForce map[int]*EnumeratedRoot
	// headErr makes AnchorHead fail for a partition: a *MalformedHeadError for
	// an unusable pointer, or any other error for a read failure.
	headErr map[int]error
	// trailingWalkSteps is the fake's MaxTrailingWalkSteps; zero selects 100.
	trailingWalkSteps int
}

func newFakeAnchorClient() *fakeAnchorClient {
	return &fakeAnchorClient{
		tier:          "fake:test-tier",
		heads:         map[int]*AnchorPointer{},
		windows:       map[int][]EnumeratedRoot{},
		proofOverride: map[string]AnchorProofResult{},
		enumerateErr:  map[int]error{},
		extraRoots:    map[string]EnumeratedRoot{},
		indexHidden:   map[string]bool{},
		headErr:       map[int]error{},
	}
}

func (f *fakeAnchorClient) Tier() string { return f.tier }

// AnchorHead returns the configured head. Real pointers always carry the named
// root's signed notary_ts_to, so a fixture head that omits it gets that value
// from the root it names (or 1 when the root is not served). A fixture head with
// no envelope is signed with the key that signed the root it names.
func (f *fakeAnchorClient) AnchorHead(_ context.Context, partition int) (*AnchorPointer, error) {
	if err := f.headErr[partition]; err != nil {
		return nil, err
	}
	h := f.heads[partition]
	if h == nil || h.Envelope != nil {
		return h, nil // absent, or a fixture that spells out its own signed head
	}
	cp := *h
	if cp.NotaryTsTo == 0 {
		cp.NotaryTsTo = 1
	}
	named := f.windows[partition]
	if r, ok := f.extraRoots[h.RootID]; ok {
		named = append(append([]EnumeratedRoot{}, named...), r)
	}
	var signer *testKeyPair
	for _, r := range named {
		if r.RootID != h.RootID {
			continue
		}
		if h.NotaryTsTo == 0 {
			if ts := r.Root.GetNotaryTsTo(); ts > 0 {
				cp.NotaryTsTo = ts
			}
		}
		if len(cp.RootHash) == 0 {
			cp.RootHash = r.Root.GetRootHash()
		}
		if v, ok := testKeys.Load(r.Root.GetKeyId()); ok {
			kp := v.(testKeyPair)
			signer = &kp
		}
	}
	if signer == nil && len(named) > 0 {
		if v, ok := testKeys.Load(named[0].Root.GetKeyId()); ok {
			kp := v.(testKeyPair)
			signer = &kp
		}
	}
	if signer == nil {
		return &cp, nil // nothing to sign with: no usable head envelope
	}
	return signer.signedHead(partition, cp), nil
}

// freezeHead pins partition's current (auto-signed) head, so later edits to the
// roots it names -- which would leave the fake unable to find the signer -- do
// not change it.
func (f *fakeAnchorClient) freezeHead(partition int) {
	h, _ := f.AnchorHead(context.Background(), partition)
	f.heads[partition] = h
}

func (f *fakeAnchorClient) EnumerateRootsInWindow(_ context.Context, partition int, fromTS, toTS int64) (RootIterator, error) {
	if err := f.enumerateErr[partition]; err != nil {
		return nil, err
	}
	var out []EnumeratedRoot
	for _, r := range f.windows[partition] {
		ts := r.Root.GetNotaryTsTo()
		if ts >= fromTS && ts < toTS && !f.indexHidden[r.RootID] {
			out = append(out, r)
		}
	}
	return SliceRoots(out), nil
}

func (f *fakeAnchorClient) VerifyAnchorProof(_ context.Context, root EnumeratedRoot, _ interface{}) (AnchorProofResult, error) {
	if r, ok := f.proofOverride[root.RootID]; ok {
		return r, nil
	}
	return AnchorProofResult{OK: true, Detail: "fake: verified"}, nil
}

func (f *fakeAnchorClient) FetchRoot(_ context.Context, partition int, rootID string) (*EnumeratedRoot, error) {
	for _, r := range f.windows[partition] {
		if r.RootID == rootID {
			r := r
			return &r, nil
		}
	}
	if r, ok := f.extraRoots[rootID]; ok {
		return &r, nil
	}
	return nil, nil
}

func (f *fakeAnchorClient) AnchorRef(_ context.Context, root EnumeratedRoot) (*notaryv1.AnchorRef, error) {
	return &notaryv1.AnchorRef{Anchor: &notaryv1.AnchorRef_S3{S3: &notaryv1.S3Anchor{
		Bucket: "fake", Key: "roots/" + root.RootID, DigestAlg: root.Root.GetHashAlg(),
		ContentDigest: mustDigest(root.Root.GetHashAlg(), root.Envelope),
	}}}, nil
}

func mustDigest(alg notaryv1.HashAlgorithm, b []byte) []byte {
	d, err := auditcore.Digest(alg, b)
	if err != nil {
		panic(err)
	}
	return d
}

// fakeNotaryServer is an httptest.Server implementing the two NDJSON
// endpoints (GET /api/v1/notary/leaves, POST /api/v1/notary/record-existence),
// driven by test-controlled in-memory data.
type fakeNotaryServer struct {
	*httptest.Server
	leaves    map[string][]LeafRow // root-id -> leaves
	existence map[string]RecordExistenceRow
	// Misbehaviour knobs for record-existence: ids whose row is dropped,
	// ids whose row is emitted twice, and extra rows for ids never requested.
	omit      map[string]bool
	duplicate map[string]bool
	unknown   []string
	// content overrides the record_pb_gz served for an id (default: the
	// fixture bytes recordPBFor(id), gzipped); noContent serves a found row
	// with the field null. skipSeen records whether the last request asked
	// for skip_content.
	content   map[string]string
	noContent map[string]bool
	skipSeen  atomic.Bool // written by concurrent handlers (partitions scan in parallel)
	t         *testing.T
}

func newFakeNotaryServer(t *testing.T) *fakeNotaryServer {
	t.Helper()
	fs := &fakeNotaryServer{leaves: map[string][]LeafRow{}, existence: map[string]RecordExistenceRow{}, omit: map[string]bool{}, duplicate: map[string]bool{}, content: map[string]string{}, noContent: map[string]bool{}, t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/notary/leaves", func(w http.ResponseWriter, r *http.Request) {
		rootID := r.URL.Query().Get("root_id")
		w.Header().Set("Content-Type", "application/x-ndjson")
		for _, l := range fs.leaves[rootID] {
			row := map[string]interface{}{"id": l.ID, "seq": l.Seq, "leaf_index": l.LeafIndex, "leaf_hash_b64": l.LeafHashB64}
			b, _ := json.Marshal(row)
			_, _ = fmt.Fprintf(w, "%s\n", b)
		}
	})
	mux.HandleFunc("/api/v1/notary/record-existence", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			IDs         []string `json:"ids"`
			SkipContent bool     `json:"skip_content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		fs.skipSeen.Store(body.SkipContent)
		w.Header().Set("Content-Type", "application/x-ndjson")
		ids := append([]string{}, body.IDs...)
		ids = append(ids, fs.unknown...)
		for _, id := range ids {
			if fs.omit[id] {
				continue
			}
			repeat := 1
			if fs.duplicate[id] {
				repeat = 2
			}
			row, ok := fs.existence[id]
			if !ok {
				// Healthy default: echo the anchored /leaves hash for this id.
				row = RecordExistenceRow{ID: id, Found: true}
				for _, ls := range fs.leaves {
					for _, l := range ls {
						if l.ID == id {
							row.LeafHashB64 = l.LeafHashB64
						}
					}
				}
			}
			var out map[string]interface{}
			if row.Found {
				out = map[string]interface{}{"id": row.ID, "found": true, "leaf_hash_b64": row.LeafHashB64}
				if !body.SkipContent {
					switch {
					case fs.noContent[id]:
						out["record_pb_gz"] = nil
					case fs.content[id] != "":
						out["record_pb_gz"] = fs.content[id]
					case row.RecordPBGzB64 != "":
						out["record_pb_gz"] = row.RecordPBGzB64
					default:
						out["record_pb_gz"] = gzipB64(fs.t, recordPBFor(id))
					}
				}
			} else {
				var aa interface{}
				if row.AuthorizedAbsent != nil {
					aa = *row.AuthorizedAbsent
				}
				out = map[string]interface{}{"id": row.ID, "found": false, "authorized_absent": aa}
			}
			b, _ := json.Marshal(out)
			for i := 0; i < repeat; i++ {
				_, _ = fmt.Fprintf(w, "%s\n", b)
			}
		}
	})
	fs.Server = httptest.NewServer(mux)
	t.Cleanup(fs.Close)
	return fs
}

func (fs *fakeNotaryServer) client() *NotaryClient {
	return &NotaryClient{BaseURL: fs.URL, HTTPClient: fs.Client()}
}

// setSignedHead installs head as partition's anchor-head and registers a
// genuinely signed root (matching to_seq/notary_ts_to) under its root-id, so
// the head pointer's signed-root cross-check passes.
func (f *fakeAnchorClient) setSignedHead(t *testing.T, kp testKeyPair, partition int, head *AnchorPointer) {
	t.Helper()
	root := buildSignedRoot(t, kp, kp.placeholder(), partition, 2, 1, head.ToSeq, head.ToSeq, head.NotaryTsTo, "", nil)
	f.extraRoots[head.RootID] = rootAs(head.RootID, root)
	f.heads[partition] = head
}

// MaxTrailingWalkSteps implements AnchorClient.
func (f *fakeAnchorClient) MaxTrailingWalkSteps() int {
	if f.trailingWalkSteps > 0 {
		return f.trailingWalkSteps
	}
	return 100
}

// FirstRootAtOrAfter mimics the discovery-index hint: the first listed root
// (windows plus extraRoots, minus hidden ones) with notary_ts_to >= ts.
func (f *fakeAnchorClient) FirstRootAtOrAfter(_ context.Context, partition int, ts int64) (*EnumeratedRoot, error) {
	if r := f.indexForce[partition]; r != nil {
		return r, nil
	}
	var best *EnumeratedRoot
	var bestTS int64
	consider := func(r EnumeratedRoot) {
		if f.indexHidden[r.RootID] {
			return
		}
		rts := r.Root.GetNotaryTsTo()
		if rts >= ts && (best == nil || rts < bestTS) {
			r := r
			best, bestTS = &r, rts
		}
	}
	for _, r := range f.windows[partition] {
		consider(r)
	}
	for _, r := range f.extraRoots {
		if int(r.Root.GetPartition()) == partition {
			consider(r)
		}
	}
	return best, nil
}

// setChainedHead is setSignedHead with the head root chained to prevID/prevHash.
func (f *fakeAnchorClient) setChainedHead(t *testing.T, kp testKeyPair, partition int, head *AnchorPointer, prevID string, prevHash []byte) {
	t.Helper()
	root := buildSignedRoot(t, kp, kp.placeholder(), partition, 2, 1, head.ToSeq, head.ToSeq, head.NotaryTsTo, prevID, prevHash)
	f.extraRoots[head.RootID] = rootAs(head.RootID, root)
	f.heads[partition] = head
}
