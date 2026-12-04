//
//  Copyright © Manetu Inc. All rights reserved.
//

package verify

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/manetu/policyengine/internal/audit/auditcore"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// accessRecordMetadataID extracts AccessRecord.metadata.id (field 1, then
// field 3) from raw protobuf bytes with a minimal wire-format walk, so the
// verifier does not depend on the generated AccessRecord schema to bind a
// bundled record to its id.
func accessRecordMetadataID(pb []byte) (string, error) {
	var id string
	err := walkProto(pb, func(field uint64, wire int, val []byte) error {
		if field != 1 || wire != 2 {
			return nil
		}
		return walkProto(val, func(f uint64, w int, v []byte) error {
			if f == 3 && w == 2 {
				id = string(v)
			}
			return nil
		})
	})
	return id, err
}

// walkProto visits every top-level field of a protobuf message. val is set for
// length-delimited fields only.
func walkProto(b []byte, visit func(field uint64, wire int, val []byte) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return errors.New("bad tag varint")
		}
		b = b[n:]
		field, wire := tag>>3, int(tag&7)
		if field == 0 {
			return errors.New("zero field number")
		}
		var val []byte
		switch wire {
		case 0:
			_, n = binary.Uvarint(b)
			if n <= 0 {
				return errors.New("bad varint value")
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return errors.New("truncated fixed64")
			}
			b = b[8:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) { // #nosec G115 -- non-negative, see above
				return errors.New("bad or truncated length-delimited field")
			}
			end := n + int(l) // #nosec G115 -- l <= len(b)-n, checked above
			val = b[n:end]
			b = b[end:]
		case 5:
			if len(b) < 4 {
				return errors.New("truncated fixed32")
			}
			b = b[4:]
		default:
			return fmt.Errorf("unsupported wire type %d", wire)
		}
		if err := visit(field, wire, val); err != nil {
			return err
		}
	}
	return nil
}

// EmbeddedRecordID returns the metadata.id embedded in an AccessRecord's
// serialized bytes, or "" when it cannot be read.
func EmbeddedRecordID(recordPB []byte) string {
	id, err := accessRecordMetadataID(recordPB)
	if err != nil {
		return ""
	}
	return id
}

// ComputeRootID recomputes a root's id from its signed fields:
//
//	digest(hash_alg, kind || u32be(partition) || u64be(from_seq) || u64be(to_seq))
//
// where kind is "batch", or "heartbeat" for an empty tree, base64url-encoded
// without padding. The result must equal the root_id the root is filed under.
func ComputeRootID(root *notaryv1.SignedRoot) (string, error) {
	if root == nil {
		return "", errors.New("no root")
	}
	kind := "batch"
	if root.GetTreeSize() == 0 {
		kind = "heartbeat"
	}
	buf := []byte(kind)
	buf = binary.BigEndian.AppendUint32(buf, root.GetPartition())
	buf = binary.BigEndian.AppendUint64(buf, root.GetFromSeq())
	buf = binary.BigEndian.AppendUint64(buf, root.GetToSeq())
	sum, err := auditcore.Digest(root.GetHashAlg(), buf)
	if err != nil {
		return "", err
	}
	return auditcore.B64URLEncode(sum), nil
}

// checkRootID returns "" when claimedID is both the id recomputed from root and
// the root_id the notary signed into it, else a description of the mismatch.
func checkRootID(claimedID string, root *notaryv1.SignedRoot) string {
	want, err := ComputeRootID(root)
	if err != nil {
		return fmt.Sprintf("root_id %q cannot be recomputed from the signed root: %v", clip(claimedID), err)
	}
	if claimedID != want {
		return fmt.Sprintf("root_id %q does not match %q recomputed from the signed root's kind, partition and covered range", clip(claimedID), want)
	}
	if signed := root.GetRootId(); signed != claimedID {
		return fmt.Sprintf("the signed root_id %q differs from the id %q the bundle holds the root under", clip(signed), clip(claimedID))
	}
	return ""
}

// checkRootStructure checks the signed digest lengths of a root against its
// hash_alg (a hard-coded 32 would be wrong for SHA-384).
func checkRootStructure(root *notaryv1.SignedRoot) string {
	n, err := auditcore.DigestLen(root.GetHashAlg())
	if err != nil {
		return err.Error()
	}
	if len(root.GetRootHash()) != n {
		return fmt.Sprintf("root_hash is %d bytes, want %d for %s", len(root.GetRootHash()), n, root.GetHashAlg())
	}
	if root.GetPrevRootId() != "" && len(root.GetPrevRootHash()) != n {
		return fmt.Sprintf("prev_root_hash is %d bytes, want %d for %s", len(root.GetPrevRootHash()), n, root.GetHashAlg())
	}
	return ""
}

// noCoverageSeq is the to_seq (and from_seq) of the heartbeat a partition signs
// before it has sealed any batch: the offset -1 carried as an unsigned value
// (2^64-1), never 0, which is a real, coverable offset.
const noCoverageSeq = ^uint64(0)

// isNeverSealedHeartbeat reports whether root is that genesis heartbeat.
func isNeverSealedHeartbeat(root *notaryv1.SignedRoot) bool {
	return root.GetTreeSize() == 0 && root.GetFromSeq() == noCoverageSeq && root.GetToSeq() == noCoverageSeq
}

// checkRootOrdering returns "" when cur legitimately follows prev, else why not.
func checkRootOrdering(cur, prev *notaryv1.SignedRoot) string {
	if cur.GetPartition() != prev.GetPartition() {
		return fmt.Sprintf("partition mismatch: root is in partition %d but its predecessor is in partition %d", cur.GetPartition(), prev.GetPartition())
	}
	if cur.GetNotaryTsTo() <= prev.GetNotaryTsTo() {
		return fmt.Sprintf("notary_ts_to is not strictly increasing: %d does not exceed its predecessor's %d", cur.GetNotaryTsTo(), prev.GetNotaryTsTo())
	}
	switch {
	case cur.GetTreeSize() == 0: // a heartbeat re-asserts its predecessor's to_seq, exactly
		if cur.GetFromSeq() == prev.GetToSeq() && cur.GetToSeq() == prev.GetToSeq() {
			return ""
		}
		return fmt.Sprintf("heartbeat covered_range {%d,%d} does not re-assert its predecessor's to_seq %d", cur.GetFromSeq(), cur.GetToSeq(), prev.GetToSeq())
	case isNeverSealedHeartbeat(prev):
		return "" // nothing was sealed before cur, so there is no offset to follow
	case cur.GetFromSeq() > prev.GetToSeq():
		return ""
	default:
		return fmt.Sprintf("from_seq %d does not exceed its predecessor's to_seq %d", cur.GetFromSeq(), prev.GetToSeq())
	}
}

// escapeControl replaces every non-printable rune with a visible \xNN (or
// \uNNNN above 0xFF) escape so bundle-supplied text can neither inject terminal
// sequences nor, in a pasted command, newlines.
func escapeControl(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

// maxEchoLen bounds bundle-supplied text copied into a failure detail, so a
// hostile bundle cannot inflate the report with one huge field.
const maxEchoLen = 128

// clip shortens s to at most maxEchoLen bytes (cut on a rune boundary), marking
// the cut with an ellipsis.
func clip(s string) string {
	if len(s) <= maxEchoLen {
		return s
	}
	n := maxEchoLen
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// shellQuote control-escapes s and wraps it in POSIX single quotes so a printed
// command is inert when pasted.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(escapeControl(s), "'", `'\''`) + "'"
}
