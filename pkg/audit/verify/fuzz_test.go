//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"errors"
	"testing"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// The verifier's input is hostile by design. These targets assert only that no
// input makes it panic and that a failure is always reported as an error or a
// non-zero verdict; the verdict rules themselves are covered by the vectors.

func FuzzVerifyBundle(f *testing.F) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	batch := n.BuildBatch(evidencetest.BatchOpts{Partition: 2, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 10},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-b", "x"), Offset: 11},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-c", "x"), Offset: 14},
	)
	bundle := evidencetest.NewBundle(batch)
	bundle.AnchorRefs[batch.RootID] = evidencetest.S3Anchor(notaryv1.HashAlgorithm_SHA_384, batch.Envelope, batch.S3Key())
	seed := evidencetest.Marshal(bundle)
	f.Add(seed)
	f.Add(seed[:len(seed)/2])
	f.Add([]byte{})

	keys, err := NewKeyring(n.Pub)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := DecodeBundle(data)
		if err != nil {
			return
		}
		res, err := VerifyBundle(b, keys, testNow, Options{ExpectedS3Bucket: "b"})
		if err == nil && res.ExitCode == 0 && len(res.Roots) == 0 {
			t.Fatalf("a bundle with no verified root passed: %x", data)
		}
	})
}

func FuzzVerifyEnvelope(f *testing.F) {
	n := evidencetest.NewNotary(7, notaryv1.HashAlgorithm_SHA_384)
	batch := n.BuildBatch(evidencetest.BatchOpts{Partition: 2, NotaryTs: 1_900_000_000_000},
		evidencetest.Leaf{RecordPB: evidencetest.RecordPB("rec-a", "x"), Offset: 10})
	f.Add(batch.Envelope)
	f.Add(batch.Envelope[:len(batch.Envelope)-1])
	f.Add([]byte{})

	keys, err := NewKeyring(n.Pub)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := VerifyEnvelope(keys, data)
		var ee *EnvelopeError
		if err != nil && !errors.As(err, &ee) {
			t.Fatalf("VerifyEnvelope returned a %T, want *EnvelopeError: %v", err, err)
		}
	})
}

func FuzzEmbeddedRecordID(f *testing.F) {
	f.Add(evidencetest.RecordPB("rec-a", "x"))
	f.Add([]byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = EmbeddedRecordID(data)
	})
}
