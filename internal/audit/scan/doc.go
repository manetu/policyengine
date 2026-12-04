//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package scan implements the online, anchor-authoritative completeness scan
// behind `mpe audit completeness`: it proves that nothing was removed from a
// window of the audit trail, which a single offline bundle (pkg/audit/verify)
// cannot show.
//
// # Specification
//
// The algorithm, the data formats it reads (S3 and immudb anchor layouts, the
// notary proxy's NDJSON endpoints) and the exact condition for every finding
// are specified in the Audit Integrity Specification,
// docs/docs/reference/audit-integrity-spec.md (published at
// https://manetu.github.io/policyengine/reference/audit-integrity-spec). That
// page is normative; this package is the reference implementation, and
// comments here refer to it as "spec <section>". Read it before reading the
// code.
//
// # Trust model, in brief
//
// The scan dials the anchor (S3 or immudb) directly, which it treats as the
// authority for which roots exist, and calls the notary's read-only proxy
// (GET /api/v1/notary/leaves, POST /api/v1/notary/record-existence) only for
// the two things the anchor does not hold: a root's leaf list and the stored
// record bytes. The proxy is untrusted. Every value taken from it is compared
// with a hash or signature the anchor vouches for, so a compromised proxy can
// only omit evidence, never forge it; omission is exactly what the scan exists
// to catch. The exception is Config.SkipContent: without the stored bytes to
// hash, a record the proxy reports as found is believed on its word, so that
// mode attests existence as reported by the proxy, not as proven.
//
// The anchor's mutable objects (the signed head pointer and the discovery
// index) are never believed on their own: the head's signature is verified
// under the pinned notary key and both are cross-checked against signed roots.
//
// A discrepancy in the audited data is a [Finding]; a configuration or
// infrastructure failure, including a response over its size budget, is
// returned as an error: a resource limit never produces a clean result, so a
// verdict does not depend on how much memory was allowed. The one bound that
// does yield a finding is the trailing-edge walk's hop limit, because a walk
// that cannot reach the window's end shows the index and the chain diverged
// (a listing-mismatch finding).
//
// # The eight steps, and where each is implemented
//
// Per partition, for a window [from_ts, to_ts) of notary_ts_to (spec
// "Completeness scan"):
//
//	step 1  enumerate roots from the anchor     order.go, s3.go, immudb_enumerate.go (EnumerateRootsInWindow)
//	step 2  root signature and chain link,
//	        and the leading edge                roots.go (checkRoot), edges.go (checkLeadingEdge)
//	step 3  each root's anchor proof            roots.go (checkRoot), s3.go, immudb_anchor.go (VerifyAnchorProof)
//	step 4  offset ordering                     roots.go (checkOffsetOrdering)
//	step 5  head pointer, tail and the
//	        trailing edge                       head.go (checkTail, checkHeadAgainstSignedRoot), edges.go (checkTrailingEdge)
//	step 6  partition coverage                  coverage.go, scan.go (scanOnePartition)
//	step 7  batch density                       pipeline.go (fetchRootLeaves), existence.go (verifyRootLeaves)
//	step 8  record existence and content        existence.go (checkExistenceChunk, checkFoundRow), content.go
//
// Step 5's trailing-edge walk runs whenever a root is listed at or after the
// window's end (AnchorClient.FirstRootAtOrAfter, a required method), wherever
// the head pointer is, and never reads the head except as a fallback start when
// the listing returns nothing and the head is at or after the end. A head that
// lags the index is therefore never a finding.
//
// Also: delete-marker detection on S3 (s3.go, called from scanOnePartition),
// the finding kinds (findings.go: [FindingKind]), counter-example bundles
// (counterexample.go), checkpoint and resume (checkpoint.go), and progress
// reporting (progress.go).
//
// Enumeration is a stream ([RootIterator]) and steps 2-8 run as one per-root
// pass that carries only the previous root, the last root and running counters,
// so memory is bounded per partition however long the window is. Response
// bodies share one budget (Config.MaxMemoryBytes, divided by planMemory across
// the most responses held at once).
//
// # Known residual risks
//
// The head pointer carries a notary signature over a head_ts that the notary
// refreshes at an operator-configured interval, so a pointer rolled back to an
// older head is a stale-head finding once that head is older than
// Config.MaxHeadAge. A rollback no older than the bound, and the tail it hides,
// is not detected: an anchor writer can replay the newest still-fresh head or
// suppress new head writes for that long. A holder of the notary key can sign
// any head. immudb reads carry no client state between runs, so nothing proves
// one run saw the same history as another. Only an independent witness of the
// latest root closes these; see spec "Residual risks".
//
// # Network bounds
//
// Fully buffered response bodies are capped at 64 MiB for immudb responses and
// 1 MiB for the S3 root and head objects (a signed envelope is a few KB). The
// --max-memory budget covers the notary's responses only; these caps, and the
// orderer's bounded run of roots sharing one notary_ts_to, sit outside it.
// /leaves rows are capped at 10,000 per root, the notary's own limit.
// Record-existence rows are capped at the number of ids requested plus a small
// slack, so a few unrequested or duplicate rows still reach step 8's
// reconciliation and become findings instead of aborting as oversized. Every
// client the New*Client constructors build has a timeout that includes the body
// read (DefaultHTTPTimeout, five minutes); a caller that supplies its own
// HTTPClient must set one. None of these limits can raise a finding on a
// healthy deployment.
//
// Two costs are not capped. The AWS SDK parses S3 list responses itself, so the
// scan does not bound their size: AWS returns at most 1,000 keys a page, but an
// S3-compatible endpoint is trusted to do the same. (A listing that does not
// advance, by repeating a continuation token or returning keys out of order, is
// refused.) And an S3 fetch of a root by id lists the whole partition prefix
// (the key embeds a timestamp the caller does not have), so the leading edge,
// the head cross-check and each step of the trailing-edge walk each pay one full
// listing; on a long-lived partition with many heartbeat roots that is a lot of
// requests, though still linear in the keys the anchor holds.
package scan
