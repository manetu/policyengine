//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// errRecordTooLarge is returned by gunzipLimited when the decompressed output
// would exceed the cap.
var errRecordTooLarge = errors.New("decompressed size exceeds limit")

// gunzipLimited gunzips b, failing with errRecordTooLarge instead of ever
// buffering more than max bytes of output. The input is attacker-controlled
// (it is whatever sits in the audited store), so the cap is what keeps a gzip
// bomb a finding rather than an outage.
func gunzipLimited(b []byte, max int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > max {
		return nil, errRecordTooLarge
	}
	return out, nil
}

// checkRecordContent is scan step 8's content check for one found record. The
// anchor-verified leaf hash (leaf.LeafHashB64, already folded into step 7's
// Merkle recompute against the signed root) is the digest, under the root's
// signed hash_alg (alg), of the record's raw protobuf bytes, so the stored
// bytes can be validated locally: gunzip them, hash them, and compare. Nothing the audited service computed is trusted --
// the bytes are untrusted input and the digest is recomputed here.
//
// It returns nil when the content hashes to the anchored leaf hash, otherwise a
// "record-content" finding: absent bytes, undecodable or oversized bytes, or a
// digest mismatch (the record was modified in place). Only the mismatch case
// sets Finding.ContentDecoded, since only then are there decoded bytes a
// counter-example bundle can embed (re-fetched, not retained). This is the
// only check that notices a record whose bytes were edited in place: a record
// carries no hash of its own, and the leaf hash the proxy reports for it comes
// from the leaf index, not from the stored bytes.
//
// Spec: audit-integrity-spec, "Completeness scan", step 8 (record content).
func checkRecordContent(alg notaryv1.HashAlgorithm, row RecordExistenceRow, leaf LeafRow, partition int, rootID string) *Finding {
	offset, leafIndex := leaf.Seq, leaf.LeafIndex
	mk := func(detail string, decoded bool) *Finding {
		return &Finding{
			Kind: KindRecordContent, Partition: partition, RootID: rootID,
			Offset: &offset, LeafIndex: &leafIndex, RecordID: row.ID,
			Detail: detail, ContentDecoded: decoded,
		}
	}
	if row.Oversized {
		return mk(fmt.Sprintf("stored record row exceeds %d bytes on the wire -- not a plausible record (substituted or padded content)", maxExistenceLineBytes), false)
	}
	if row.RecordPBGzB64 == "" {
		return mk("record reported found but its stored content (record_pb_gz) is missing or empty -- sealed content was stripped or never returned", false)
	}
	gz, err := base64.StdEncoding.DecodeString(row.RecordPBGzB64)
	if err != nil {
		return mk("stored record content is not valid base64 -- the stored bytes were corrupted", false)
	}
	pb, err := gunzipLimited(gz, maxRecordPBBytes)
	switch {
	case errors.Is(err, errRecordTooLarge):
		return mk(fmt.Sprintf("stored record content decompresses to more than %d bytes -- not a plausible record (gzip bomb or substituted content)", maxRecordPBBytes), false)
	case err != nil:
		return mk("stored record content is not valid gzip -- the stored bytes were corrupted", false)
	}
	want, err := auditcore.B64URLDecode(leaf.LeafHashB64)
	if err != nil {
		return mk("anchor-verified leaf hash is not decodable, so stored content cannot be compared", false)
	}
	got, err := auditcore.Digest(alg, pb)
	if err != nil {
		return mk(fmt.Sprintf("stored record content cannot be hashed: %v", err), true)
	}
	if bytes.Equal(got, want) {
		return nil
	}
	return mk("stored record bytes do not hash to the anchor-verified leaf hash -- the record content was modified after it was sealed", true)
}

// FetchStoredRecord re-fetches id's stored record from the notary and returns its
// decompressed bytes, or nil (not an error) when the record no longer yields
// decodable bytes. The bytes are untrusted: the offline verifier hashes them
// itself, so a counter-example that embeds them lets it re-derive any mismatch
// independently.
func FetchStoredRecord(ctx context.Context, notary *NotaryClient, id string) ([]byte, error) {
	rows, err := notary.RecordExistence(ctx, []string{id}, false)
	if err != nil {
		return nil, fmt.Errorf("re-fetching record %q: %w", id, err)
	}
	for _, row := range rows {
		if row.ID != id || !row.Found || row.Oversized || row.RecordPBGzB64 == "" {
			continue
		}
		gz, err := base64.StdEncoding.DecodeString(row.RecordPBGzB64)
		if err != nil {
			return nil, nil
		}
		pb, err := gunzipLimited(gz, maxRecordPBBytes)
		if err != nil {
			return nil, nil
		}
		return pb, nil
	}
	return nil, nil
}
