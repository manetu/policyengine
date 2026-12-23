//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/manetu/policyengine/internal/cli/verifyio"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// mustFprintln writes to w and discards the error. w is stdout/stderr in
// practice, where a write failure is unactionable and would otherwise trip
// errcheck at every call site in this file.
func mustFprintln(w io.Writer, a ...interface{}) {
	_, _ = fmt.Fprintln(w, a...)
}

// mustFprintf is mustFprintln's formatted counterpart.
func mustFprintf(w io.Writer, format string, a ...interface{}) {
	_, _ = fmt.Fprintf(w, format, a...)
}

// libraryOptionNames maps the option names the library embeds in its detail
// strings to the CLI flags that set them.
var libraryOptionNames = strings.NewReplacer(
	"Options.RequireChain", "--require-chain",
	"Options.RequireAnchor", "--require-anchor",
	"Options.AcceptS3ConsistencyOnly", "--accept-s3-consistency-only",
)

// cliDetail sanitizes a library detail string for terminal output and renders
// library option names as the corresponding CLI flags.
func cliDetail(s string) string {
	return libraryOptionNames.Replace(verifyio.Sanitize(s))
}

// statusLabel renders an IntegrityStatus as it is printed (upper-cased,
// hyphenated).
func statusLabel(status auditverify.IntegrityStatus) string {
	switch status {
	case auditverify.StatusVerified:
		return "VERIFIED"
	case auditverify.StatusTampered:
		return "TAMPERED"
	case auditverify.StatusUnverifiable:
		return "CANNOT VERIFY"
	default:
		return string(status)
	}
}

// shortHex renders the first n bytes of h as hex followed by an ellipsis when
// h is longer. Hex is safe to print verbatim.
func shortHex(h []byte, n int) string {
	if len(h) > n {
		return hex.EncodeToString(h[:n]) + "…"
	}
	return hex.EncodeToString(h)
}

// formatRecordLine renders one record's result line:
// "Record <id>: <STATUS> (<detail>; leaf=<hash prefix>, merkle=OK, root=<root hash prefix>…)".
// root is the verified signed root the record claims, or nil when it was not
// verified.
func formatRecordLine(rec auditverify.RecordResult, root *notaryv1.SignedRoot) string {
	var hints []string
	if len(rec.LeafHash) > 0 {
		hints = append(hints, "leaf="+shortHex(rec.LeafHash, 8))
	}
	if rec.MerkleOK != nil {
		if *rec.MerkleOK {
			hints = append(hints, "merkle=OK")
		} else {
			hints = append(hints, "merkle=FAIL")
		}
	}
	if len(root.GetRootHash()) > 0 {
		hints = append(hints, "root="+shortHex(root.GetRootHash(), 6))
	}
	suffix := ""
	if len(hints) > 0 {
		suffix = "; " + strings.Join(hints, ", ")
	}
	return fmt.Sprintf("Record %s: %s (%s%s)", verifyio.Sanitize(rec.RecordID), statusLabel(rec.Status), cliDetail(rec.Detail), suffix)
}

// joinSanitized renders untrusted ids for display.
func joinSanitized(ids []string) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = verifyio.Sanitize(id)
	}
	return strings.Join(out, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// bundleHeadline states that every bundled record verified (or how many did
// not), with counts. A record id that occurs at several positions counts once
// in the distinct total. It makes no completeness claim.
func bundleHeadline(result auditverify.Result) string {
	n := len(result.Records)
	verified := 0
	for _, r := range result.Records {
		if r.Status == auditverify.StatusVerified {
			verified++
		}
	}
	d := result.DistinctRecords
	switch {
	case n == 0:
		return "Bundle contains no records — nothing verified"
	case result.SetStatus == auditverify.SetComplete && d == n:
		return fmt.Sprintf("All %d bundled %s verified", n, plural(n, "record", "records"))
	case result.SetStatus == auditverify.SetComplete:
		return fmt.Sprintf("All %d distinct %s verified (%d bundled leaves; a record id at several positions counts once)", d, plural(d, "record", "records"), n)
	default:
		return fmt.Sprintf("Bundle NOT fully verified: %d of %d bundled %s verified (%d distinct record %s)",
			verified, n, plural(n, "leaf", "leaves"), d, plural(d, "id", "ids"))
	}
}

// hashAlgs lists the distinct hash algorithms of the verified roots, sorted.
func hashAlgs(result auditverify.Result) []string {
	seen := map[string]bool{}
	for _, r := range result.Roots {
		seen[r.Root.GetHashAlg().String()] = true
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// sortedRootIDs returns the verified root ids ordered by covered range, then id.
func sortedRootIDs(result auditverify.Result) []string {
	ids := make([]string, 0, len(result.Roots))
	for id := range result.Roots {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := result.Roots[ids[i]].Root, result.Roots[ids[j]].Root
		if a.GetPartition() != b.GetPartition() {
			return a.GetPartition() < b.GetPartition()
		}
		return a.GetFromSeq() < b.GetFromSeq()
	})
	return ids
}

// describePositions renders every position of a duplicated record id with its
// leaf hash, so a conflicting pair is shown side by side.
func describePositions(ps []auditverify.DuplicatePosition) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = fmt.Sprintf("(partition %d, offset %d) leaf_hash %s", p.Partition, p.Offset, hex.EncodeToString(p.LeafHash))
	}
	return strings.Join(parts, "; ")
}

// immudbAnchored reports whether an immudb anchor was actually verified (every
// root, for a set bundle). Only that ties a bundle to something the notary
// key holder cannot rewrite on their own.
func immudbAnchored(result auditverify.Result) bool {
	if result.ImmudbCounts != nil {
		return result.ImmudbCounts.State() == auditverify.AnchorSetVerified
	}
	return result.ImmudbResult != nil && result.ImmudbResult.Status == auditverify.AnchorVerified
}

// verdictLine renders the single, unambiguous trailing summary line for
// exitCode, following auditverify.Result.ExitCode's convention (0 = complete
// and verified, 1 = tampered or failed, 4 = cannot verify because a root names an
// unpinned key). Any other value (not currently produced by VerifyBundle) falls
// back to the generic FAILED wording rather than silently omitting a verdict.
func verdictLine(exitCode int) string {
	switch exitCode {
	case 0:
		return fmt.Sprintf("RESULT: OK (exit %d)", exitCode)
	case auditverify.ExitUnknownKey:
		return fmt.Sprintf("RESULT: CANNOT VERIFY (exit %d)", exitCode)
	default:
		return fmt.Sprintf("RESULT: FAILED (exit %d)", exitCode)
	}
}

// s3ConsistentLabel is shown for a passing s3 anchor (the library reports
// AnchorConsistent / AnchorSetConsistent): the check only recomputes the content
// digest from the bundle's own signed root and never contacts S3, so anyone can
// attach a consistent s3 anchor to a genuine root.
const s3ConsistentLabel = "CONSISTENT (bundle binding only, S3 not contacted)"

// printAnchorCounts renders a set bundle's anchor line: one of verified,
// consistent, failed, skipped or partial, with the counts behind it.
func printAnchorCounts(w io.Writer, name string, c auditverify.AnchorCounts) {
	state := strings.ToUpper(string(c.State()))
	if c.State() == auditverify.AnchorSetConsistent {
		state = s3ConsistentLabel
	}
	mustFprintf(w, "%s anchor: %s — %s\n", name, state, c.Detail())
}

// unpinnedRoots maps the id of every root signed under a key the auditor has
// not pinned to the key_id it names. A signature that names no key_id is
// malformed, not a rotation, and is not in the map.
func unpinnedRoots(result auditverify.Result) map[string]string {
	out := map[string]string{}
	for id, ef := range result.RootFailures {
		if ef != nil && ef.Kind == auditverify.FailUnpinnedKeyID && ef.KeyID != "" {
			out[id] = ef.KeyID
		}
	}
	return out
}

// maxMismatchRoots bounds how many unpinned roots are spelled out: a bundle
// controls how many roots it carries, and every key id that matters is also
// listed once in "Key ids this bundle needs".
const maxMismatchRoots = 10

// printKeyMismatch explains an exit-4 result: which roots could not be verified,
// which keys the bundle needs, what was pinned, and what to do about it. The
// wording matches the bundled verifier in the Manetu service. Ids come from the
// bundle and are sanitised.
func printKeyMismatch(w io.Writer, km auditverify.KeyIDMismatch) {
	pinned := joinSanitized(km.PinnedKeyIDs)
	for i, r := range km.Roots {
		if i == maxMismatchRoots {
			mustFprintf(w, "  (and %d more %s signed by keys that are not pinned)\n", len(km.Roots)-i, plural(len(km.Roots)-i, "root", "roots"))
			break
		}
		mustFprintf(w, "  key-id mismatch: cannot verify root %s, signed by key %s, which is not in your pinned keyring (pinned: %s). "+
			"This may be a normal key rotation: obtain the retired keys (the notary's published keyring, for example GET /api/v1/notary/public-keys?format=pem) "+
			"and re-run with --public-key for each, or once with the concatenated PEM. "+
			"If no rotation is known to have happened, treat this as a possible forgery.\n",
			verifyio.Sanitize(r.RootID), verifyio.Sanitize(r.KeyID), pinned)
	}
	mustFprintf(w, "  Key ids this bundle needs: %s\n", joinSanitized(km.NeededKeyIDs))
	switch {
	case km.ExpectedRecordVerified != nil && *km.ExpectedRecordVerified:
		mustFprintln(w, "  The record you asked for (--expect-record-id) itself verified; only a root it chains to, signed by an unpinned key, is unproven.")
	case km.VerifiedRecords > 0:
		mustFprintf(w, "  %d bundled %s verified; the rest sit under a root signed by an unpinned key.\n",
			km.VerifiedRecords, plural(km.VerifiedRecords, "record", "records"))
	}
}

// printResult prints result to w. The output format is documented in
// docs/docs/reference/cli/audit.md ("Output Lines"); script on the RESULT line
// and the exit code, not on the wording of the other lines.
func printResult(w io.Writer, result auditverify.Result) {
	rootIDs := sortedRootIDs(result)
	for _, id := range rootIDs {
		r := result.Roots[id].Root
		mustFprintf(w, "Root %s: VERIFIED (key_id %s, hash %s, partition %d, seq %d-%d, %d %s)\n",
			verifyio.Sanitize(id), verifyio.Sanitize(result.Roots[id].KeyID), r.GetHashAlg(), r.GetPartition(), r.GetFromSeq(), r.GetToSeq(),
			r.GetTreeSize(), plural(int(r.GetTreeSize()), "leaf", "leaves")) // #nosec G115 -- display only
	}
	failedIDs := make([]string, 0, len(result.RootFailures))
	for id := range result.RootFailures {
		failedIDs = append(failedIDs, id)
	}
	sort.Strings(failedIDs)
	unpinned := unpinnedRoots(result)
	for _, id := range failedIDs {
		if keyID, ok := unpinned[id]; ok {
			mustFprintf(w, "Root %s: CANNOT VERIFY — signed by key_id %s, which is not in the pinned keyring\n", verifyio.Sanitize(id), verifyio.Sanitize(keyID))
			continue
		}
		mustFprintf(w, "Root %s: FAILED — %s\n", verifyio.Sanitize(id), cliDetail(result.RootFailures[id].Error()))
	}

	for _, rec := range result.Records {
		var root *notaryv1.SignedRoot
		if v, ok := result.Roots[rec.RootID]; ok {
			root = v.Root
		}
		mustFprintln(w, formatRecordLine(rec, root))
	}

	switch {
	case result.RootSigMissing:
		mustFprintln(w, "Root signature: MISSING (bundle carries no signed roots; nothing to verify the records against)")
	case len(result.RootFailures) > len(unpinned) || len(result.RootIDMismatches) > 0:
		mustFprintln(w, "Root signature: TAMPERED (a signed root failed verification)")
	case len(unpinned) > 0:
		mustFprintln(w, "Root signature: CANNOT VERIFY (key-id mismatch, possible key rotation)")
		if result.KeyMismatch != nil {
			printKeyMismatch(w, *result.KeyMismatch)
		}
	default:
		mustFprintln(w, "Root signature: OK")
	}

	if result.HashAlgProblem != "" {
		mustFprintf(w, "Hash algorithm: FAIL — %s\n", cliDetail(result.HashAlgProblem))
	} else if algs := hashAlgs(result); len(algs) > 0 {
		mustFprintf(w, "Hash algorithm: %s\n", strings.Join(algs, ", "))
	}

	chainLabel := "FAIL"
	switch result.ChainStatus {
	case auditverify.ChainOK:
		chainLabel = "OK"
	case auditverify.ChainCaveat:
		chainLabel = "CAVEAT"
	}
	mustFprintf(w, "Chain continuity: %s — %s\n", chainLabel, cliDetail(result.ChainDetail))

	if result.FloorOK != nil && !*result.FloorOK {
		mustFprintln(w, "Retention floor: WARNING — a root's notary_ts_to is below the authorized retention floor")
	} else if result.FloorOK == nil {
		mustFprintln(w, "Retention floor: ERROR — the retention policy could not be evaluated")
	}

	// The per-root counts line is authoritative; the aggregate summary adds the
	// reason for a failure (or the database-pin note for a success).
	if result.ImmudbCounts != nil {
		printAnchorCounts(w, "immudb", *result.ImmudbCounts)
		if r := result.ImmudbResult; r != nil {
			mustFprintf(w, "  immudb anchor %s: %s\n", r.Status, cliDetail(r.Detail))
		}
	} else if result.ImmudbResult != nil {
		switch result.ImmudbResult.Status {
		case auditverify.AnchorVerified:
			mustFprintf(w, "immudb anchor: VERIFIED — %s\n", cliDetail(result.ImmudbResult.Detail))
		case auditverify.AnchorFailed:
			mustFprintf(w, "immudb anchor: FAILED — %s\n", cliDetail(result.ImmudbResult.Detail))
		case auditverify.AnchorSkipped:
			mustFprintf(w, "immudb anchor: SKIPPED — %s\n", cliDetail(result.ImmudbResult.Detail))
		}
	}

	if result.S3Counts != nil {
		printAnchorCounts(w, "s3", *result.S3Counts)
		if r := result.S3Result; r != nil {
			mustFprintf(w, "  s3 anchor %s: %s\n", r.Status, cliDetail(r.Detail))
		}
	} else if result.S3Result != nil {
		switch result.S3Result.Status {
		case auditverify.AnchorConsistent:
			mustFprintf(w, "s3 anchor: "+s3ConsistentLabel+" — %s\n", cliDetail(result.S3Result.Detail))
		case auditverify.AnchorFailed:
			mustFprintf(w, "s3 anchor: FAILED — %s\n", cliDetail(result.S3Result.Detail))
		case auditverify.AnchorSkipped:
			mustFprintf(w, "s3 anchor: SKIPPED — %s\n", cliDetail(result.S3Result.Detail))
		}
	}

	if result.ExpectedRecordMissing {
		mustFprintln(w, "Expected record: FAIL — no verified record in the bundle embeds the id given with --expect-record-id")
	}
	for _, m := range result.RootIDMismatches {
		mustFprintf(w, "Root id: FAIL — %s\n", verifyio.Sanitize(m))
	}
	for _, d := range result.Informational() {
		mustFprintf(w, "Note: record id %s appears at %d positions with identical content (%s); counted once. Informational only, it does not affect the result.\n",
			verifyio.Sanitize(d.RecordID), len(d.Positions), describePositions(d.Positions))
	}
	for _, d := range result.Conflicts() {
		mustFprintf(w, "Duplicate records: FAIL — record id %s appears at %d positions with different content: %s\n",
			verifyio.Sanitize(d.RecordID), len(d.Positions), describePositions(d.Positions))
	}
	if result.RequestedPresent {
		mismatch := len(result.MissingRequested) > 0 || len(result.Unrequested) > 0
		if mismatch {
			mustFprintf(w, "Requested ids: MISMATCH — missing from bundle: [%s]; not in requested_ids: [%s]\n",
				joinSanitized(result.MissingRequested), joinSanitized(result.Unrequested))
		}
		if len(result.DuplicateRequested) > 0 {
			mustFprintf(w, "Requested ids: DUPLICATED — requested_ids repeats: [%s] (a finding about the unsigned request, not about the evidence)\n",
				joinSanitized(result.DuplicateRequested))
		}
		if !mismatch && len(result.DuplicateRequested) == 0 {
			mustFprintf(w, "Requested ids: OK — all %d declared requested_ids present (declaration is unsigned)\n", result.RequestedCount)
		}
	}
	mustFprintln(w, bundleHeadline(result))
	mustFprintln(w, "Note: a bundle does not prove completeness — it cannot show that no records were omitted. Use `mpe audit completeness` against the anchor for that.")

	// A single, unambiguous trailing verdict line driven directly by the exit
	// code. Some component lines above are each correct in isolation but can
	// look contradictory next to a non-zero exit code (for example a record line
	// reading VERIFIED when the retention policy could not be parsed), and
	// nothing else ties them together.
	if result.ExitCode == 0 && !immudbAnchored(result) {
		mustFprintln(w, "Anchoring: NOT ANCHORED — the signed roots check out against the pinned key, but no independent immudb anchor was verified (for an immudb anchor pass --immudb-public-key and --require-anchor immudb; for an S3 anchor run `mpe audit completeness`). Whoever holds the notary signing key could have produced a self-consistent bundle.")
	}
	mustFprintln(w, verdictLine(result.ExitCode))

	if len(result.AnchorCmds) > 0 {
		mustFprintln(w)
		mustFprintln(w, "Anchor verification commands:")
		types := make([]string, 0, len(result.AnchorCmds))
		for t := range result.AnchorCmds {
			types = append(types, t)
		}
		sort.Strings(types)
		for _, t := range types {
			mustFprintf(w, "  [%s] %s\n", verifyio.Sanitize(t), verifyio.Sanitize(result.AnchorCmds[t]))
		}
	}
}
