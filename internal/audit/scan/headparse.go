//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"fmt"
	"math"

	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// parseSignedHead is the single structural parser for an anchored head, shared
// by the S3 and immudb backends so both reject exactly the same inputs. The
// stored value is a serialized SignedEnvelope carrying a SignedHead. It rejects
// bytes that are not an envelope, an envelope whose payload_type is not the
// head type, a payload that does not decode, a head naming another partition,
// an empty root_id or root_hash, and a non-positive notary_ts_to or head_ts.
// Fields this reader does not know are tolerated (protobuf forward
// compatibility). It does NOT verify the signature, key id, format_version or
// hash_alg (see headAuthDetail): a head that is not authentic still parses, so
// the authenticity check can name the problem precisely.
//
// where names the stored object for error messages.
//
// Spec: audit-integrity-spec, "Signed head".
func parseSignedHead(partition int, where string, body []byte) (*AnchorPointer, error) {
	bad := func(format string, args ...interface{}) (*AnchorPointer, error) {
		return nil, &MalformedHeadError{Partition: partition, Detail: where + ": " + fmt.Sprintf(format, args...)}
	}
	var env notaryv1.SignedEnvelope
	if err := proto.Unmarshal(body, &env); err != nil {
		return bad("not a serialized signed envelope: %v", err)
	}
	if env.GetPayloadType() != verify.HeadPayloadType {
		return bad("payload_type must be %q", verify.HeadPayloadType)
	}
	var h notaryv1.SignedHead
	if err := proto.Unmarshal(env.GetPayload(), &h); err != nil {
		return bad("the head payload does not decode: %v", err)
	}
	if int64(h.GetPartition()) != int64(partition) {
		return bad("the head is signed for partition %d, not %d", h.GetPartition(), partition)
	}
	// The tip of a never-sealed partition is its genesis heartbeat, whose to_seq
	// is 2^64-1 (offset -1); the head copies it.
	toSeq := noCoverageOffset
	if h.GetToSeq() != noCoverageSeq {
		if h.GetToSeq() > math.MaxInt64 {
			return bad("to_seq %d is out of range", h.GetToSeq())
		}
		toSeq = int64(h.GetToSeq()) // #nosec G115 -- bounded above
	}
	if h.GetNotaryTsTo() <= 0 || h.GetHeadTs() <= 0 {
		return bad("a positive notary_ts_to and head_ts are required")
	}
	if h.GetRootId() == "" || len(h.GetRootHash()) == 0 {
		return bad("root_id and root_hash are required")
	}
	return &AnchorPointer{
		RootID: h.GetRootId(), RootHash: h.GetRootHash(), HashAlg: h.GetHashAlg(),
		ToSeq:      toSeq,
		NotaryTsTo: h.GetNotaryTsTo(), HeadTs: h.GetHeadTs(), Envelope: append([]byte(nil), body...),
	}, nil
}
