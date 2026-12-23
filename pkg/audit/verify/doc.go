//
//  Copyright © Manetu Inc. All rights reserved.
//

// Package verify is a self-contained, offline verifier for Manetu audit
// verification bundles. It has no dependency on OPA, envoy, the policy-engine
// decision path or the immudb SDK: every anchor proof is checked by hand, with
// no third-party cryptography beyond the standard library, so that an auditor
// can read all of it. The shared hashing, Merkle, retention and immudb-leaf
// primitives live in internal/audit/auditcore, which is part of what an
// auditor reads.
//
// # Specification
//
// The rules this package implements are specified in the Audit Integrity
// Specification, docs/docs/reference/audit-integrity-spec.md (published at
// https://manetu.github.io/policyengine/reference/audit-integrity-spec), and the
// bundle format is the protobuf schema in protos/manetu/policyengine/notary/v1.
// This package is the reference implementation. Someone writing an independent
// verifier needs only those pages and the conformance vectors.
//
// A bundle is produced by Manetu's notary service, the component
// that seals batches of access records into signed Merkle roots and anchors them
// externally. This repository contains only the verifier. Nothing here trusts
// the notary service or the bundle: the only trust roots are the public keys the
// caller pins (see [Keyring] and [Options]) and the caller's own clock.
//
// # What a bundle is
//
// A verification bundle (VerificationBundle, file extension .mpeb) is
// the artifact needed to audit one access record, or a set of them: for each
// record its verbatim protobuf bytes (record_pb), its leaf hash and a Merkle
// inclusion proof, and, keyed by root id, the signed root envelopes and the
// references to their external anchors. A single-record bundle and a set bundle
// have the same shape.
//
// Signed data is always carried as opaque bytes inside a SignedEnvelope
// and never re-encoded, so what is verified is exactly what was signed. The
// signature covers the domain-separated [PAE] of the payload type and payload.
//
// # How a record is proven
//
// There is no per-record signature. A record is proven by recomputing its leaf
// hash from the verbatim record_pb, folding the Merkle inclusion proof over the
// positioned leaf, and checking that the result is the root_hash of a signed
// root that verifies against a pinned key.
//
//	envelope signature and framing            VerifyEnvelope (rules 1 to 5 below)
//	leaf hash and record_id binding           VerifyBundle (verify.go)
//	Merkle inclusion over the positioned leaf VerifyBundle, PositionedLeafHash
//	root id, root chain, retention floor      ComputeRootID, VerifyBundle
//	immudb anchor                             VerifyImmudbAnchor
//	S3 anchor binding                         VerifyS3Anchor
//
// # Verifier rules
//
//  1. The key is selected by the signature's key_id among the pinned keys.
//  2. The algorithm is taken from the pinned key, never from data.
//  3. A signature whose alg disagrees with the key type is rejected.
//  4. A payload whose signed key_id differs from the envelope key_id is rejected.
//  5. An unknown format_version or schema_major, and any *_UNSPECIFIED enum, is rejected.
//  6. hash_alg must not be mixed within a bundle (SHA-384 by default; SHA-256 is supported).
//  7. A record id that occurs at several positions is benign, and reported as
//     informational, when every occurrence has the same leaf hash (an
//     at-least-once producer retry); with different leaf hashes it is an
//     anomaly that fails the bundle and carries both leaves as the counter-example.
//
// A pass of the S3 check is reported as AnchorConsistent, not
// AnchorVerified: it shows that the s3 reference matches the bundle's own signed
// root, not that the S3 object exists, because S3 is never contacted. Whoever
// builds a bundle can therefore attach a consistent s3 anchor to an object that
// was never written, so a REQUIRED s3 anchor (RequireAnchor.S3, or
// ExpectedS3Bucket, which implies it) that is only consistent fails unless
// Options.AcceptS3ConsistencyOnly says the caller will confirm existence
// another way, with the fetch command the result carries.
//
// # What a bundle cannot show
//
// A static, offline bundle cannot prove that a record was deleted, as opposed to
// modified, so this package derives no completeness verdict from tree_size or
// leaf-index coverage. Detecting a record silently dropped from the notary's
// store is the job of the online, anchor-authoritative completeness scan
// (`mpe audit completeness`, package internal/audit/scan). Together with that
// scan, the evidence proves the integrity and completeness of what the notary
// sealed; it does not prove that every authorization decision produced a
// record.
//
// # Determinism
//
// For a given bundle, keys, options and trusted time, the verdict and everything
// printed about it are the same on every run and never depend on Go's randomized
// map iteration order. Roots are ordered by from_seq (ties broken by id) before
// any chain or retention decision, and anchor cross-check commands are emitted in
// sorted root-id order.
//
// # Entry point
//
// Decode a bundle with [DecodeBundle], parse the notary's public key(s) with
// [ParsePublicKey] (or [ParsePublicKeys] for a whole keyring file), pin them with [NewKeyring], and call [VerifyBundle], which
// requires the keyring: a root whose key_id matches no pinned key is never
// checked against another key. It is reported as unverifiable (StatusUnverifiable,
// KeyIDMismatch, ExitUnknownKey) when that is the only problem, because after a
// key rotation a retired key's roots look exactly like this, and any other
// failure still wins.
// Pin the immudb server key separately in Options.ImmudbPublicKey (a single
// key, not a keyring).
package verify
