//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/manetu/policyengine/internal/cli/verifyio"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	eventsv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/events/v1"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// NonAuthoritativeNotice labels everything `inspect` prints. Inspect decodes;
// it never checks a signature, a Merkle proof or an anchor.
const NonAuthoritativeNotice = "NON-AUTHORITATIVE: decoded for reading only. Nothing below has been verified (no signature, Merkle proof or anchor was checked), and a tampered bundle decodes just as readily as a genuine one. Use `mpe audit bundle verify` to establish trust."

// InspectFlags registers the mpe audit bundle inspect subcommand's flags.
var InspectFlags = []cli.Flag{
	&cli.BoolFlag{
		Name:  "json",
		Usage: "Emit one JSON document (bytes fields are base64, as protobuf JSON defines them) instead of the text summary. It carries \"authoritative\": false and the same notice",
	},
}

// InspectUsage documents the inspect subcommand and its exit codes.
func InspectUsage() string {
	return strings.Join([]string{
		"Decodes a Manetu audit verification bundle, its embedded AccessRecords and its",
		"signed root/head payloads into readable output, WITHOUT verifying anything.",
		"All output is labelled non-authoritative; use `mpe audit bundle verify` to",
		"establish trust.",
		"",
		"Usage: mpe audit bundle inspect [--json] [<bundle.mpeb> | -]",
		"",
		"Exit codes:",
		"  0  the bundle decoded (this says nothing about whether it is genuine)",
		"  3  bundle could not be read or parsed, or invalid flag value (including an",
		"     unrecognized flag)",
	}, "\n")
}

// ExecuteInspect is the inspect subcommand's cli.ActionFunc. Like verify it
// exits the process itself so that its exit code is exactly 0 or 3.
func ExecuteInspect(_ context.Context, cmd *cli.Command) error {
	code := RunInspect(cmd, os.Stdout, os.Stderr)
	os.Exit(code)
	return nil // unreachable
}

// RunInspect decodes and prints the bundle and returns the process exit code.
func RunInspect(cmd *cli.Command, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			mustFprintf(stderr, "Error: internal error (the inspector crashed): %s\n", verifyio.Sanitize(fmt.Sprint(r)))
			code = verifyio.ExitUsage
		}
	}()
	path, ok := bundleArg(cmd, stderr)
	if !ok {
		return verifyio.ExitUsage
	}
	if path == "" || path == "-" {
		stdinNotice(stderr, term.IsTerminal(int(os.Stdin.Fd()))) // #nosec G115 -- a file descriptor fits in int
	}
	data, err := loadBundle(path)
	if err != nil {
		mustFprintf(stderr, "Error: failed to load bundle: %v\n", err)
		return verifyio.ExitUsage
	}
	b, err := auditverify.DecodeBundle(data)
	if err != nil {
		mustFprintf(stderr, "Error: %v\n", err)
		return verifyio.ExitUsage
	}
	doc := Inspect(b)
	out := &verifyio.TrackingWriter{W: stdout}
	if cmd.Bool("json") {
		err = writeInspectJSON(out, doc)
	} else {
		writeInspectText(out, doc)
	}
	if err != nil {
		mustFprintf(stderr, "Error: %v\n", err)
		return verifyio.ExitUsage
	}
	return verifyio.CleanOnlyIfDelivered(0, out, stderr)
}

// InspectDoc is the decoded, unverified view of a bundle.
type InspectDoc struct {
	Authoritative bool             `json:"authoritative"`
	Notice        string           `json:"notice"`
	Type          string           `json:"type"`
	SchemaMajor   uint32           `json:"schema_major"`
	SchemaMinor   uint32           `json:"schema_minor"`
	RequestedIDs  []string         `json:"requested_ids,omitempty"`
	Records       []InspectRecord  `json:"records"`
	Roots         []InspectRoot    `json:"signed_roots"`
	Anchors       []InspectAnchors `json:"anchor_refs,omitempty"`
}

// InspectRecord is one bundled record, with its AccessRecord decoded.
type InspectRecord struct {
	RecordID     string          `json:"record_id"`
	RootID       string          `json:"root_id"`
	HashAlg      string          `json:"hash_alg"`
	LeafHashHex  string          `json:"leaf_hash_hex"`
	Proof        json.RawMessage `json:"proof,omitempty"`
	AccessRecord json.RawMessage `json:"access_record,omitempty"`
	DecodeError  string          `json:"access_record_decode_error,omitempty"`
}

// InspectRoot is one embedded signed envelope with its payload decoded.
type InspectRoot struct {
	RootID      string          `json:"root_id"`
	PayloadType string          `json:"payload_type"`
	Signatures  json.RawMessage `json:"signatures,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
	DecodeError string          `json:"decode_error,omitempty"`
}

// InspectAnchors is a root's anchor references.
type InspectAnchors struct {
	RootID  string          `json:"root_id"`
	Anchors json.RawMessage `json:"anchors"`
}

var (
	pjson = protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: false}
)

// marshalProto renders m as JSON, or returns nil when it cannot be rendered;
// callers report that rather than showing an empty value.
func marshalProto(m proto.Message) json.RawMessage {
	b, err := pjson.Marshal(m)
	if err != nil {
		return nil
	}
	return b
}

// Inspect decodes b without verifying it. Records and roots appear in a stable
// order (bundle order for records, root_id order for roots).
func Inspect(b *notaryv1.VerificationBundle) InspectDoc {
	doc := InspectDoc{
		Authoritative: false,
		Notice:        NonAuthoritativeNotice,
		Type:          b.GetType(),
		SchemaMajor:   b.GetSchemaMajor(),
		SchemaMinor:   b.GetSchemaMinor(),
		RequestedIDs:  b.GetRequestedIds(),
		Records:       []InspectRecord{},
		Roots:         []InspectRoot{},
	}
	for _, r := range b.GetRecords() {
		ir := InspectRecord{
			RecordID:    r.GetRecordId(),
			RootID:      r.GetRootId(),
			HashAlg:     r.GetHashAlg().String(),
			LeafHashHex: hex.EncodeToString(r.GetLeafHash()),
		}
		if r.GetProof() != nil {
			ir.Proof = marshalProto(r.GetProof())
		}
		var ar eventsv1.AccessRecord
		if err := proto.Unmarshal(r.GetRecordPb(), &ar); err != nil {
			ir.DecodeError = "record_pb does not decode as an AccessRecord"
		} else if ir.AccessRecord = marshalProto(&ar); ir.AccessRecord == nil {
			// protojson refuses a string field holding invalid UTF-8.
			ir.DecodeError = "record_pb decodes but cannot be rendered as JSON (a string field is not valid UTF-8)"
		}
		doc.Records = append(doc.Records, ir)
	}
	ids := make([]string, 0, len(b.GetSignedRoots()))
	for id := range b.GetSignedRoots() {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		doc.Roots = append(doc.Roots, inspectRoot(id, b.GetSignedRoots()[id]))
	}
	anchorIDs := make([]string, 0, len(b.GetAnchorRefs()))
	for id := range b.GetAnchorRefs() {
		anchorIDs = append(anchorIDs, id)
	}
	sort.Strings(anchorIDs)
	for _, id := range anchorIDs {
		doc.Anchors = append(doc.Anchors, InspectAnchors{RootID: id, Anchors: marshalProto(b.GetAnchorRefs()[id])})
	}
	return doc
}

func inspectRoot(id string, raw []byte) InspectRoot {
	ir := InspectRoot{RootID: id}
	var env notaryv1.SignedEnvelope
	if err := proto.Unmarshal(raw, &env); err != nil {
		ir.DecodeError = "envelope does not decode as a SignedEnvelope"
		return ir
	}
	ir.PayloadType = env.GetPayloadType()
	sigs := make([]json.RawMessage, 0, len(env.GetSignatures()))
	for _, s := range env.GetSignatures() {
		sigs = append(sigs, marshalProto(s))
	}
	if sb, err := json.Marshal(sigs); err == nil {
		ir.Signatures = sb
	}
	var payload proto.Message
	switch env.GetPayloadType() {
	case auditverify.RootPayloadType:
		payload = &notaryv1.SignedRoot{}
	case auditverify.HeadPayloadType:
		payload = &notaryv1.SignedHead{}
	default:
		ir.DecodeError = "payload_type is neither a root nor a head; payload not decoded"
		return ir
	}
	if err := proto.Unmarshal(env.GetPayload(), payload); err != nil {
		ir.DecodeError = "payload does not decode"
		return ir
	}
	if ir.Payload = marshalProto(payload); ir.Payload == nil {
		ir.DecodeError = "payload decodes but cannot be rendered as JSON (a string field is not valid UTF-8)"
	}
	return ir
}

func writeInspectJSON(w io.Writer, doc InspectDoc) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, verifyio.EscapeJSONUnprintable(buf.String()))
	return err
}

func indentJSON(raw json.RawMessage, prefix string) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, prefix, "  "); err != nil {
		return verifyio.EscapeJSONUnprintable(prefix + string(raw))
	}
	return verifyio.EscapeJSONUnprintable(buf.String())
}

func writeInspectText(w io.Writer, doc InspectDoc) {
	mustFprintln(w, "*** "+NonAuthoritativeNotice+" ***")
	mustFprintln(w)
	mustFprintf(w, "Bundle: type=%s schema=%d.%d records=%d signed_roots=%d\n",
		verifyio.Sanitize(doc.Type), doc.SchemaMajor, doc.SchemaMinor, len(doc.Records), len(doc.Roots))
	if len(doc.RequestedIDs) > 0 {
		mustFprintf(w, "Requested ids (declared, unsigned): %s\n", joinSanitized(doc.RequestedIDs))
	}
	for i, r := range doc.Records {
		mustFprintf(w, "\nRecord %d/%d (non-authoritative): id=%s root=%s hash_alg=%s leaf=%s\n",
			i+1, len(doc.Records), verifyio.Sanitize(r.RecordID), verifyio.Sanitize(r.RootID), r.HashAlg, shortHex(mustHex(r.LeafHashHex), 8))
		if r.Proof != nil {
			mustFprintf(w, "  Merkle proof (unchecked):\n%s\n", indentJSON(r.Proof, "    "))
		}
		if r.DecodeError != "" {
			mustFprintf(w, "  AccessRecord: %s\n", r.DecodeError)
			continue
		}
		mustFprintf(w, "  AccessRecord (decoded from record_pb, unverified):\n%s\n", indentJSON(r.AccessRecord, "    "))
	}
	for _, r := range doc.Roots {
		mustFprintf(w, "\nSigned envelope for root %s (signature NOT checked): payload_type=%s\n", verifyio.Sanitize(r.RootID), verifyio.Sanitize(r.PayloadType))
		if r.Signatures != nil {
			mustFprintf(w, "  signatures (unchecked): %s\n", indentJSON(r.Signatures, "  "))
		}
		if r.DecodeError != "" {
			mustFprintf(w, "  %s\n", r.DecodeError)
			continue
		}
		mustFprintf(w, "  payload (decoded, unverified):\n%s\n", indentJSON(r.Payload, "    "))
	}
	for _, a := range doc.Anchors {
		mustFprintf(w, "\nAnchor references for root %s (not checked):\n%s\n", verifyio.Sanitize(a.RootID), indentJSON(a.Anchors, "    "))
	}
	mustFprintln(w)
	mustFprintln(w, "*** "+NonAuthoritativeNotice+" ***")
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}
