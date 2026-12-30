---
sidebar_position: 5
---

# Verification Bundle Schema

Complete reference for the **verification bundle**: the self-contained, binary artifact needed to independently audit a tamper-evident access-log record, or a set of records. <FeatureChip variant="premium" />

A verification bundle embeds everything a verifier needs: the verbatim protobuf bytes of each record, its leaf hash and Merkle inclusion proof, the signed batch roots (as signed envelopes, exactly as signed), and references to the external anchor (immudb or S3 — a deployment configures exactly one anchor backend, never both).

A bundle is a serialized protobuf message, `manetu.policyengine.notary.v1.VerificationBundle`, stored in a file with the extension **`.mpeb`**. The message is defined in [`protos/manetu/policyengine/notary/v1/bundle.proto`](https://github.com/manetu/policyengine/blob/main/protos/manetu/policyengine/notary/v1/bundle.proto) (with `evidence.proto`, `envelope.proto` and `crypto.proto`); that file is the authoritative field list. This page describes what each part means and the offline verification steps. The byte-level rules those steps rely on (the signed-envelope PAE, hashing, the positioned leaf, immudb and S3 layouts, retention arithmetic) are in the [Audit Integrity Specification](/reference/audit-integrity-spec), which is normative.

**No live PolicyEngine service is required to verify a bundle**: that is the entire point of the format. Once you have a bundle and the out-of-band trust root, verification is fully offline.

Audit-log notarization (batch Merkle sealing, external anchoring, and this bundle format) is a <FeatureChip variant="premium" /> capability built on the [audit integration](/concepts/audit).

## Obtaining a Bundle

A bundle is exported by the deployment that sealed the record(s); ask the operator for one, or see its API documentation. It is a binary protobuf message. If the API returns it as text, the text is the **standard-alphabet base64** of the serialized `VerificationBundle`: decode it and write the bytes to a `.mpeb` file, and that file is the bundle.

```bash
base64 --decode < bundle.b64 > record.mpeb
mpe audit bundle verify --public-key notary-public-key.pem record.mpeb
```

The `mpe audit bundle verify` CLI command performs fully offline verification of a bundle you have already fetched; it is a **verifier**, not a bundle producer. `mpe audit completeness` is the one exception: when it finds a discrepancy, it assembles and writes a **counter-example bundle** pinpointing the exact finding; see [Counter-Example Bundles](#counter-example-bundles).

### Reading a bundle

A `.mpeb` file is binary. To read it, use

```bash
mpe audit bundle inspect record.mpeb          # text summary
mpe audit bundle inspect --json record.mpeb   # one JSON document (protobuf bytes fields are base64)
```

which decodes the bundle, every embedded `AccessRecord`, and the payload of every embedded root. `inspect` is **non-authoritative**: it verifies nothing, so a tampered bundle decodes exactly as readily as a genuine one. Use `mpe audit bundle verify` to establish trust. See the [CLI reference](/reference/cli/audit#audit-bundle-inspect).

## Obtaining the Trust Root (public key)

The signing public key must be obtained *out-of-band*: do **not** trust a key that comes exclusively from a live service endpoint.

| Source | How |
|--------|-----|
| Customer audit repository | for example `<repo>/audit/public-key.pem` |
| Service HTTP (secondary) | `GET /api/v1/notary/public-key` (requires the deployment's normal API authentication) |

The key is an ML-DSA-87 public key (FIPS 204) in PEM (SubjectPublicKeyInfo) form. Its **key id** is the first 16 hex characters of the SHA-384 of its DER encoding.

## Message Structure

```
VerificationBundle
  type             string   "manetu-audit-verification-bundle"
  schema_major     uint32   1
  schema_minor     uint32   additive-only
  records          repeated BundledRecord
  signed_roots     map<root_id, bytes>        # each value: a serialized SignedEnvelope, verbatim
  anchor_refs      map<root_id, AnchorRefs>   # each: repeated AnchorRef { oneof ImmudbAnchor | S3Anchor }
  requested_ids    repeated string            # declared, unsigned

BundledRecord
  record_id        string
  root_id          string                     # which signed_roots entry seals this record
  record_pb        bytes                      # verbatim AccessRecord bytes
  hash_alg         HashAlgorithm
  leaf_hash        bytes                      # digest(hash_alg, record_pb)
  proof            MerkleProof { leaf_index, partition, offset, notary_ts, audit_path[ {hash, side} ] }
```

There is **one shape for every bundle**: a single-record bundle and a set bundle differ only in how many `records` they carry. A predecessor root, when included so that the chain can be walked offline, is simply another entry in `signed_roots`.

Points that matter to a reader:

- **Signed data is never re-encoded.** Each `signed_roots` value is the serialized `SignedEnvelope` exactly as signed; inside it, the `SignedRoot` is carried as opaque bytes. `record_pb` is the exact `AccessRecord` byte string that was hashed. A verifier verifies and hashes the bytes it receives, and decodes them only afterwards.
- **A record has no signature of its own.** It is proven by recomputing `leaf_hash` from `record_pb` and folding its inclusion proof to the `root_hash` of a signed root. The root's signature is what authenticates every record beneath it.
- **The proof's fields are unsigned but bound.** `leaf_index`, `partition`, `offset` and `notary_ts` are not themselves signed (nor is `record_id`, which is checked against the id inside `record_pb`), but they are hashed into the positioned leaf (see the spec's [positioned leaf](/reference/audit-integrity-spec#positioned-leaf)), and `partition` and `notary_ts` must equal the signed root's values, so none can be altered without breaking inclusion.
- **`type`, `schema_major`, `schema_minor` and `requested_ids` are unsigned**, and are never evidence. `type` and `schema_major` are a fail-fast gate (below); `requested_ids` is only a declaration of what the bundle was assembled for.
- **`anchor_refs` are references, not proofs in themselves.** See Steps 7 and 8.

### The fail-fast gate

Before any cryptographic work, a verifier checks that `type` is `"manetu-audit-verification-bundle"` (rejecting a wrong kind of input with a clear error) and that `schema_major` is a version it supports (only `1`). A greater `schema_minor` is accepted: minor versions are additive, and protobuf tolerates unknown fields. A bundle that fails the gate, or that does not decode as a `VerificationBundle`, is rejected outright (`mpe audit bundle verify` exit code 3), before any signature, hash or proof is examined.

## Verification Algorithm (Step-by-Step)

A third-party verifier MUST perform all steps. Any single failure invalidates the bundle. This is the algorithm that `mpe audit bundle verify` implements. The rules it applies are the spec's [verifier rules](/reference/audit-integrity-spec#verifier-rules); every step is language-agnostic.

### Step 1: Verify each signed root envelope

For every entry of `signed_roots`, decode the value as a `SignedEnvelope` and apply the spec's [envelope rules](/reference/audit-integrity-spec#verifier-rules), in this order:

1. `payload_type` is the root type (`application/vnd.manetu.notary.root.v1`) and the envelope carries **exactly one** signature;
2. `Signature.alg` is specified and known, the **pinned key is selected by `Signature.key_id`**, and `alg` agrees with that key's type (the algorithm is always taken from the pinned key, never from the bundle);
3. the signature verifies over `PAE(payload_type, payload)` ([PAE](/reference/audit-integrity-spec#envelope));
4. only then decode `payload` as a `SignedRoot`: `format_version` is `2`, `hash_alg` is a supported value (`SHA_384` or `SHA_256`), and the payload's signed `key_id` **equals** the envelope's `key_id`.

Then check that the `signed_roots` key is the [`root_id`](/reference/audit-integrity-spec#root-id) recomputed from the signed root's `hash_alg`, kind, `partition`, `from_seq` and `to_seq`, and that `root_hash` (and `prev_root_hash`, when `prev_root_id` is set) are exactly `digest-len(hash_alg)` bytes.

A bundle with no signed roots at all has nothing to verify its records against, and fails. A root whose `key_id` is missing fails closed, and one whose `key_id` matches no pinned key is never checked against whichever key happened to be supplied: it is reported as *cannot verify* and `mpe audit bundle verify` exits 4 (not 1) when nothing else failed, because after a key rotation the retired key's roots look exactly like this. Any other failure still exits 1, and exit 4 is never a pass. `mpe audit bundle verify` accepts `--public-key` more than once to pin a keyring (for example the retired and the current notary key across a rotation).

### Step 2: No mixed hash algorithms

Every root and record in the bundle MUST use the same `hash_alg`; a record's `hash_alg` MUST also equal its root's. A bundle that mixes algorithms fails.

### Step 3: Recompute each record's leaf hash and bind its id

For each `BundledRecord`:

```
alg       = record.hash_alg                         # SHA_384 or SHA_256; UNSPECIFIED or unknown fails
leaf_hash = digest(alg, record_pb)                  # must equal record.leaf_hash
```

`record_pb` MUST be present. Then read `metadata.id` from the `AccessRecord` bytes (field 1, then its field 3) and require it to equal `record_id`: a mismatch, an empty id, or `record_pb` that does not decode is tampering. The record's `root_id` MUST name a verified entry of `signed_roots`.

### Step 4: Verify the Merkle inclusion proof

Against the record's signed root `R` (see the spec's [inclusion proof](/reference/audit-integrity-spec#inclusion-proof) for the full rules):

1. `proof.partition == R.partition`, `proof.notary_ts == R.notary_ts_to`, and `R.from_seq <= proof.offset <= R.to_seq`;
2. `proof.leaf_index < R.tree_size`;
3. every hash is `digest-len(alg)` bytes, the path has the exact length the tree shape dictates, and each `side` is `LEFT` or `RIGHT` as `leaf_index` and `tree_size` imply (at most 64 steps);
4. compute the [positioned leaf](/reference/audit-integrity-spec#positioned-leaf)
   `digest(alg, u32be(R.partition) ‖ i64be(proof.offset) ‖ u64be(proof.leaf_index) ‖ i64be(R.notary_ts_to) ‖ leaf_hash ‖ u32be(len(rec.record_id)) ‖ rec.record_id)`, the leaf node `digest(alg, 0x00 ‖ positioned_leaf)`, and fold the path (`node = digest(alg, 0x01 ‖ left ‖ right)`);
5. the result MUST equal `R.root_hash`.

A record that passes Steps 1 to 4 is **verified**. Anything else is `TAMPERED`; there is no third state, because a record either verifies against a signed root or it does not.

### Step 5: Duplicate record ids

If a record id occurs at more than one position in the bundle (rule 7): when every occurrence has the **same leaf hash** it is a benign producer retry, reported informationally and counted once; when the leaf hashes **differ** it is an anomaly (a relabelling or substitution looks like this), every occurrence is marked `TAMPERED`, and the conflicting leaves are the counter-example. A record id repeated within `requested_ids` is a separate finding about the unsigned request, and fails the bundle.

### Step 6: Root chain, ordering and retention

*Chain.* A root with an empty `prev_root_id` is a genesis root. Otherwise, if its predecessor is present in `signed_roots`, it must link: `prev_root_hash` equals the predecessor's `root_hash`, both are in the same partition, `notary_ts_to` strictly increases, and `from_seq` exceeds the predecessor's `to_seq` (equal only for a heartbeat, `tree_size` 0; a root whose predecessor is a never-sealed heartbeat is exempt, since no offset precedes it). Two roots that name the same `prev_root_id` are a fork and also **fail** the chain, even when that predecessor is not in the bundle. A violation **fails** the chain. If the predecessor is *not* in the bundle the link cannot be checked offline; that is a **caveat**, not a failure (walking the full chain is the job of `mpe audit completeness`). `--require-chain` turns such a caveat into a failure only when the bundled roots of a partition are not one contiguous chain: more than one root has no predecessor in the bundle (a hole), or the one root whose predecessor is absent is not linked to by any bundled root. A bundle that merely starts partway through the history (the one open old end, linked to by a bundled root) stays a caveat. Roots are checked in order of `from_seq`, so output never depends on map iteration order.

*Partition rules.* Regardless of links, per partition: at most one root has an empty `prev_root_id` and it is the earliest by `notary_ts_to`; the `[from_seq, to_seq]` ranges of roots with `tree_size` > 0 do not overlap; and a `(partition, offset)` appears under one root only, otherwise the records at it are tampered. Any breach fails the chain.

*Retention floor.* Determine the authorized retention floor from the root's signed `retention` policy:

- absent, or `RETAIN_ALL`: floor 0 (no deletion is authorized);
- `RELATIVE`: floor is `trusted_now_ms - duration(P)`, where `P` is an ISO 8601 duration converted to a fixed number of milliseconds (a year is 365 days and a month is 30.4375 days; it is not calendar arithmetic; see [Retention](/reference/audit-integrity-spec#retention));
- `MODE_UNSPECIFIED`, any other mode, or an unparsable duration **fails closed**: never silently treated as `RETAIN_ALL`.

A floor that parses is reported and does not change the exit code: a record that is present and verified stays verified whatever the floor says. A policy that cannot be evaluated does change it (exit 1). The floor only decides whether a record's *absence* is authorized, which matters to `mpe audit completeness`, not to a bundle that carries the record. For a set bundle the floor is evaluated once, against the root with the smallest `notary_ts_to` and that root's own policy. `trusted_now_ms` is supplied out-of-band (`--trusted-now`: RFC 3339, a date, `now` or epoch milliseconds); it must not be read from the bundle.

### Step 7: Optional immudb anchor verification (fail-closed)

If a root has an `ImmudbAnchor`, `mpe audit bundle verify --immudb-public-key <key.pem>` validates it against a pinned immudb server public key (an out-of-band trust root, never read from the bundle):

```bash
mpe audit bundle verify --public-key notary-public-key.pem \
           --immudb-public-key immudb-public-key.pem \
           bundle.mpeb
```

Four checks and a freshness bound, all of which MUST pass, in the order the spec defines them (the byte layouts are in the spec's [immudb anchor](/reference/audit-integrity-spec#immudb-anchor)):

1. **Entry-hash binding**: `entry_hash`, recomputed from the bundle's own `root_id` and signed-root envelope bytes as immudb's HTree leaf, equals the anchor's. This ties a genuine immudb entry to *this* bundle.
2. **Inclusion**: `entry_hash` reaches `tx_eh` through `inclusion_proof` (empty for the single-entry transaction the notary writes).
3. **ALH binding**: recomputing the accumulator hash from `tx_prev_alh`, `tx_ts`, `tx_version`, `tx_nentries`, `tx_eh`, `tx_bl_tx_id` and `tx_bl_root` reproduces `tx_hash`.
4. **State signature**: `state_signature` verifies, under the pinned immudb key, over `u32be(len(database)) ‖ database ‖ u64be(tx_id) ‖ tx_hash`.

**Freshness bound**: `-5 minutes <= tx_ts*1000 - notary_ts_to <= --max-anchor-delay` (default 24 hours).

`state_pubkey` is advisory and is never a trust root. Hashes inside immudb are SHA-256 regardless of the root's `hash_alg`. A proof with any component missing is a failure, not a pass.

| immudb public key supplied | `--require-anchor immudb` | Anchor present | Result |
|----------------------------|---------------------------|----------------|--------|
| no | no | no | SKIPPED |
| no | no | yes | SKIPPED (validation needs the key) |
| no | yes | any | **FAILED, exit 1** (fail closed) |
| yes | no | no | SKIPPED |
| yes | any | yes | VERIFIED, or **FAILED, exit 1** |
| yes | yes | no | **FAILED, exit 1** (a stripped anchor) |

Pin the database with `--expect-immudb-database`: the immudb signing key identifies a server, not a database.

### Step 8: Optional S3 / WORM anchor content binding (fail-closed)

S3 needs no out-of-band key: `S3Anchor.content_digest` is a pure function of the signed-root envelope, so the verifier recomputes it and rejects an `S3Anchor` that does not commit to this bundle's root:

```bash
mpe audit bundle verify --public-key notary-public-key.pem --require-anchor s3 --accept-s3-consistency-only bundle.mpeb
```

Without `--accept-s3-consistency-only`, a required s3 anchor that is only consistent is exit 1 (see the table below): the offline check cannot show that the object exists, and whoever builds a bundle can attach a consistent anchor to an object that was never written. The flag says you will confirm existence another way.

This validates that `S3Anchor.digest_alg` equals the root's own signed `hash_alg` (the unsigned anchor cannot choose another), that `content_digest == digest(digest_alg, signed-root envelope bytes)`, the digest of the exact bytes the object holds, that `key` is the one the signed root implies (`roots/<partition>/<notary_ts_to, 19 digits>-<root_id>.pb`), and that `version_id` is present. With `--expect-s3-bucket <name>` (which implies `--require-anchor s3`) it also requires the anchor's `bucket` to match; the signed root does not name a bucket, so without that pin the output says the bucket is not pinned. It does **not** itself reach S3, and anyone can attach an `S3Anchor` to a genuine root, so a passing check shows only that the reference is *consistent* with the bundle, not that the object exists (the CLI prints `CONSISTENT (bundle binding only, S3 not contacted)`, never `VERIFIED`). The live object fetch is manual, below, or is done by `mpe audit completeness`.

| `--require-anchor s3` | `S3Anchor` present | `content_digest` present | Binding valid (digest, key, `version_id`, pinned bucket) | Result |
|-----------------------|--------------------|--------------------------|----------------|--------|
| no | no | n/a | n/a | SKIPPED |
| no | yes | no | n/a | SKIPPED (the binding cannot be checked) |
| no | yes | yes | yes | CONSISTENT (bundle binding only, S3 not contacted) |
| no | yes | yes | no | **FAILED, exit 1** (a mismatch is checked even without `--require-anchor`) |
| yes | yes | yes | yes | **FAILED, exit 1** ("only consistency-checked"): it cannot be shown to exist offline. With `--accept-s3-consistency-only`: CONSISTENT (bundle binding only, S3 not contacted) |
| yes | yes | yes | no | **FAILED, exit 1** (with or without `--accept-s3-consistency-only`) |
| yes | yes | no | n/a | **FAILED, exit 1** (fail closed: the reference carries no content digest to check) |
| yes | no | n/a | n/a | **FAILED, exit 1** (fail closed on a stripped anchor) |

Unlike immudb, an `s3` binding mismatch fails **regardless of `--require-anchor`**: no key is needed, so a present binding is always checked. More than one anchor of the same kind for one root is a failure.

## Supplementary Manual Verification

Confirming an S3 anchor against the *live* object store is optional and manual: `mpe audit bundle verify` never contacts a network.

```bash
# Fetch the version-pinned object. It is the root's serialized SignedEnvelope, byte for byte;
# its digest must equal the anchor's content_digest.
aws s3api get-object --bucket <bucket> --key <key> --version-id <version_id> /tmp/root.pb
```

Read `bucket`, `key` and `version_id` from `mpe audit bundle inspect --json record.mpeb`. The CLI also prints an `aws s3api head-object` command per root whose S3 anchor passed the binding checks (never for a failed one), and the immudb database and transaction reference, for independent cross-checking. Use a bucket you already know holds the notary's objects, or pin it with `--expect-s3-bucket`: the bucket in the bundle is not signed.

### Bundles carry no completeness claim

A static, offline bundle cannot reliably prove a record was *deleted*, as opposed to modified: it can only attest to what it happens to embed. `mpe audit bundle verify` therefore performs everything the steps above describe for every record in a set bundle, but derives no completeness verdict, and does not infer one from `tree_size` or from the offsets a bundle covers. Detecting a record silently dropped from the notary's own store is the job of the online, anchor-authoritative scan, `mpe audit completeness`.

The printed headline (`All N bundled records verified` / `Bundle NOT fully verified: ...`) is **not** a completeness verdict: it is a plain roll-up of "did every record in this bundle verify", and a `Note:` line says so on every run. Nor does a clean result mean that every authorization decision produced a record: see [What the evidence proves](/reference/audit-integrity-spec#what-the-evidence-proves).

### Counter-example bundles

`mpe audit completeness` (see the [CLI reference](/reference/cli/audit#audit-completeness)) is, alongside the deployment's own export, the other bundle *producer*: when its batch-density, record-existence or record-content check finds a discrepancy, it writes a portable `.mpeb` bundle pinpointing that exact finding, independently re-verifiable with `mpe audit bundle verify`. A counter-example differs from a normal bundle:

- **`records` may be empty.** For a `record-existence` finding there is no record to embed, so the bundle names the missing record's id in `requested_ids`, and the verifier reports the sealed record as missing. A `record-content` finding whose stored bytes decoded but did not hash to the anchored leaf hash embeds a `BundledRecord` whose `record_pb` is the modified bytes, so the offline verifier re-derives the mismatch itself; if the bytes were missing or undecodable there is nothing to embed. A `batch-density` finding embeds no record: the leaf list that failed to recompute is untrusted, and a proof for it would misrepresent unproven data as evidence.
- **The anchored root is embedded** in `signed_roots` (and its predecessor, when known, so the chain link can be re-checked), together with the anchor reference.

Because of this, re-verifying a counter-example with `mpe audit bundle verify` never exits 0: it exits 1 ("a requested record is missing", or "leaf hash mismatch: record_pb has been modified", or, for `batch-density`, a failure to establish inclusion). These are the correct, expected outcomes for a bundle whose entire purpose is proving a tamper finding.

## Field Reference

| Field | Type | Notes |
|-------|------|-------|
| `type` | string | Always `"manetu-audit-verification-bundle"`. Unsigned; a precondition check only. |
| `schema_major` | uint32 | `1`. Any other value is refused. |
| `schema_minor` | uint32 | A greater value than the verifier knows is accepted (additive-only by policy). |
| `records[]` | `BundledRecord` | The records the bundle proves. May be empty (a counter-example). |
| `signed_roots` | map | `root_id` to serialized `SignedEnvelope` (verbatim). The key MUST be the root id recomputed from the signed root. |
| `anchor_refs` | map | `root_id` to `AnchorRefs` (`repeated AnchorRef`). At most one anchor of each kind per root; a deployment writes only one kind. |
| `requested_ids[]` | string | Optional. **Unsigned** declaration of the ids the bundle was assembled for; a mismatch with `records[]`, or a repeated id, fails the bundle. Not a completeness proof. |
| `BundledRecord.record_id` | string | Bound to the `AccessRecord`'s embedded `metadata.id`. |
| `BundledRecord.root_id` | string | The `signed_roots` entry that seals the record. |
| `BundledRecord.record_pb` | bytes | Verbatim `AccessRecord` bytes, hashed as given. |
| `BundledRecord.hash_alg` | enum | `SHA_384` (default) or `SHA_256`; MUST equal the root's. |
| `BundledRecord.leaf_hash` | bytes | `digest(hash_alg, record_pb)`; `digest-len(hash_alg)` bytes. |
| `MerkleProof.leaf_index` | uint64 | 0-based position in the batch tree; the `index` of the positioned leaf. |
| `MerkleProof.partition` | uint32 | Must equal the signed root's `partition`. |
| `MerkleProof.offset` | int64 | The record's source offset; the `offset` of the positioned leaf; within the root's `[from_seq, to_seq]`. |
| `MerkleProof.notary_ts` | int64 | Must equal the signed root's `notary_ts_to`. |
| `MerkleProof.audit_path[]` | `{hash, side}` | Sibling hashes from the leaf up; `side` is `LEFT` or `RIGHT`. |
| `ImmudbAnchor` | message | `tx_id`, `database`, `inclusion_proof[]`, `tx_hash` (ALH), `tx_nentries`, `tx_eh`, `state_signature`, `state_pubkey` (advisory), `entry_hash`, `tx_ts` (seconds), `tx_version`, `tx_bl_tx_id`, `tx_bl_root`, `tx_prev_alh`. immudb's own hashes are SHA-256. See Step 7. |
| `S3Anchor` | message | `bucket`, `key` (`roots/<partition>/<notary_ts_to, 19 digits>-<root_id>.pb`), `version_id`, `digest_alg`, `content_digest`. See Step 8. |

The fields of a `SignedRoot` (carried inside each `signed_roots` envelope) are listed in the spec's [Roots](/reference/audit-integrity-spec#roots).

## Cryptographic Algorithms

| Algorithm | Use | Notes |
|-----------|-----|-------|
| ML-DSA-87 | Root and head signatures | The only notary key type (FIPS 204, CNSA 2.0). Pure ML-DSA with an empty context, over the PAE. |
| ECDSA P-256 over SHA-256 | immudb state signature only | Verified with the pinned immudb key. |
| SHA-384 | Default `hash_alg`: leaf hashes, Merkle nodes, `root_id`, digests. Always used for `key_id`. | |
| SHA-256 | Supported `hash_alg`. Also immudb's internal hashes and the S3 server checksum, regardless of `hash_alg`. | |

## Security Notes

- **Do not trust the key from a live endpoint alone.** The service could be compromised. Always cross-check against the customer's audit repository copy.
- `SignedRoot.prev_root_id` links successive batch roots into a tamper-evident chain; a predecessor included in `signed_roots` lets the verifier walk that link offline (Step 6). A predecessor that is absent degrades chain verification to a non-fatal caveat rather than a confirmed link (use `--require-chain` to insist).
- The `anchor_refs` are *references*, not proofs in themselves. Always re-fetch and re-verify the referenced objects from their respective systems, or run `mpe audit completeness`.

## Encoding Notes

A bundle is binary protobuf; no text encoding is involved except in two places:

- **Text transport** carries the whole bundle as standard-alphabet base64 (RFC 4648 §4, with padding). Decode it once to obtain the `.mpeb` bytes.
- **`mpe audit bundle inspect --json`** renders protobuf `bytes` fields as base64, as protobuf's JSON mapping defines them, and adds `leaf_hash_hex` for each record. It is a reading aid, not an input to verification.

`root_id` is base64url without padding (RFC 4648 §5) in its text form. A verifier compares decoded bytes for every digest, never base64 text; `root_id` is the one value compared in its canonical text form.

## Changelog

| Version | Notes |
|---------|-------|
| 1.0 | Protobuf `VerificationBundle` (`.mpeb`). Signed roots are `SignedEnvelope`s carried verbatim and signed over a domain-separated PAE; records are proven by leaf hash and Merkle inclusion under a signed root (no per-record signature); `hash_alg` is `SHA_384` by default with `SHA_256` supported; signatures are ML-DSA-87. The fail-fast gate is `type` and `schema_major`. |

## See Also

- [Audit Integrity Specification](/reference/audit-integrity-spec): The normative rules (envelope and PAE, byte layouts, anchors, completeness algorithm, what the evidence proves) behind the steps on this page
- [Audit & Access Records](/concepts/audit): Conceptual overview of the audit trail this bundle format verifies
- [AccessRecord Schema Reference](/reference/access-record): The record type embedded in `BundledRecord.record_pb`
- [CLI Reference](/reference/cli): `mpe` command reference, including `mpe audit bundle verify` and `mpe audit bundle inspect`
