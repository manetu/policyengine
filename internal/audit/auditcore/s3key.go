//
//  Copyright © Manetu Inc. All rights reserved.
//

package auditcore

import (
	"fmt"
	"strconv"
)

// NotaryTSPadWidth is the width of the zero-padded notary_ts_to in an S3 root
// key; it fits any non-negative int64.
const NotaryTSPadWidth = 19

// PadNotaryTS renders ts as the fixed-width, zero-padded decimal that makes S3
// keys sort in notary_ts_to order.
func PadNotaryTS(ts int64) string {
	return fmt.Sprintf("%0*d", NotaryTSPadWidth, ts)
}

// S3RootKey is the object key of a signed root in the S3 anchor layout:
//
//	roots/<partition>/<19-digit-zero-padded-notary_ts_to>-<root_id>.pb
//
// Every input is signed into the root, so a verifier can derive the key
// rather than trust the unsigned one an anchor carries. The offline verifier
// (pkg/audit/verify) and the completeness scan (internal/audit/scan) share
// this one definition.
func S3RootKey(partition uint32, notaryTsTo int64, rootID string) string {
	return "roots/" + strconv.FormatUint(uint64(partition), 10) + "/" + PadNotaryTS(notaryTsTo) + "-" + rootID + ".pb"
}
