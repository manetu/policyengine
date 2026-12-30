---
sidebar_position: 4
---

# Audit Integrity Specification

The normative specification of Manetu's tamper-evident audit trail: what a verifier trusts, what the evidence proves
and does not prove, the exact byte-level rules for every hash and signature, the layout of the anchored data, and the
algorithm for proving that no sealed record was removed. <FeatureChip variant="premium" />

This page exists so that an auditor does not have to take our word for the integrity of the audit trail. It is
written so that you can:

1. **Read it** and judge whether the design gives the guarantees we claim.
2. **Review and build the reference verifier** in this repository
   (`pkg/audit/verify`, `internal/audit/scan`, `cmd/mpe/subcommands/audit`) and compare it with this page.
3. **Write your own verifier** from this page and the [protobuf schema](#formats) alone, in any language, and check it
   against the [conformance vectors](#conformance-vectors).

If you find that the code and this page disagree, or that this page leaves something you would have to guess, that is
a defect in the documentation. Please [open an issue](https://github.com/manetu/policyengine/issues) to report it.

## How the pages fit together {#reading-guide}

| Page | Role |
|------|------|
| **This page** | Normative rules: trust model, what the evidence proves, primitives, byte layouts, anchor and proxy wire formats, the completeness algorithm, finding kinds. |
| [Verification Bundle Schema](/reference/verification-bundle-schema) | The `.mpeb` bundle format (a protobuf message) and the offline verification steps that use the rules below. |
| [`mpe audit` CLI reference](/reference/cli/audit) | How to run the reference implementation: flags, output, exit codes. |
| [Audit & Access Records](/concepts/audit) | Conceptual overview. |
| [FIPS build](/reference/fips-build) | How to obtain and check the FIPS 140 variant of the reference implementation. |

The words MUST, MUST NOT and SHOULD are used as in RFC 2119.

### Terms {#terms}

- **Notary**: the component of Manetu's PolicyEngine service that seals batches of access records into signed Merkle
  roots and writes them to an anchor. It is part of the Premium Edition and is not published here; this repository
  contains only the *verifier*.
- **Access record**: one policy decision, serialized as an `AccessRecord` protobuf. See the
  [AccessRecord schema](/reference/access-record).
- **Partition**: an independent, numbered sequence of batch roots. A record belongs to exactly one partition.
- **Batch root**: a signed Merkle root over one batch of records from one partition, chained to the partition's
  previous root.
- **Heartbeat root**: a root with no leaves (`tree_size` 0) that the notary seals once a partition goes idle, so that a
  quiet partition can be told apart from a deleted one.
- **Anchor**: an external store, outside the notary's control, that holds every signed root: either immudb or
  S3-compatible object storage with Object Lock (WORM). A deployment uses exactly one.
- **Head**: the signed, per-partition pointer to the latest anchored root; see [Signed head](#signed-head).
- **PAE**: the pre-authentication encoding, a length-prefixed framing of an envelope's payload type and payload. It is
  the byte string that is signed; see [Signed envelope and PAE](#envelope).
- **SPKI**: the DER `SubjectPublicKeyInfo` encoding of a public key, which also names its algorithm.
- **WORM**: write once, read many: storage that cannot be altered or deleted before a retention date (S3 Object Lock).
- **`trusted_now`**: the verifier's own clock reading (`--trusted-now`), against which retention floors, lock dates and
  head age are judged. It never comes from the audited system.
- **Verifier**: any program that implements this page.

## What the evidence proves {#what-the-evidence-proves}

Read this section first. It states, in an auditor's terms, what a clean verification result does and does not mean.

**The evidence proves** the integrity and completeness of everything that reached the notary's input log and was
sealed. For that set of records, a clean result means:

- no record was **modified** after sealing (each record's bytes hash to a leaf that is folded into a signed root);
- no record was **removed** after sealing (the online [completeness scan](#completeness-algorithm) recomputes every
  root from its leaves, checks every leaf against a stored record, and checks that the chain of roots is unbroken and
  reaches the partition's attested tip);
- no record was **reordered** or moved to another position (a record's position is hashed into its leaf);
- the roots themselves were produced by the holder of the pinned notary key and were recorded in an external anchor
  that the notary cannot rewrite, to the extent stated under [Residual risks](#residual-risks).

**The evidence does not prove** that every authorization decision produced a record. A record can be lost *before* it
reaches the notary's input log, and nothing downstream can detect a record that never arrived. The ways this can
happen are protocol-visible obligations of the access-log producer, not properties of the evidence:

- a record is lost at the producer under weak acknowledgement settings (the log did not durably accept it);
- a record is dropped under back-pressure rather than blocking the decision path;
- the producing process is killed while records are still queued and unsent.

An audit-grade deployment SHOULD therefore run the access-log producer so that a record is acknowledged only after it
is durably replicated and is never dropped in favor of progress, with a replicated input log. A deployment that relaxes
those settings is still tamper-evident for what it sealed, but an
auditor MUST NOT read a clean result as "no decision went unrecorded".

**Duplicates are legitimate.** A producer that retries after an uncertain failure may seal the same record twice, at
two positions. A verifier reports a record id that occurs at several positions with an **identical leaf hash** as
informational and does not fail; the same id with **different** leaf hashes is an anomaly (relabelling or
substitution) and fails ([rule 7](#verifier-rules)).

## Trust model {#trust-model}

### What a verifier trusts

A verifier trusts exactly the following, each supplied **out-of-band** (never read from the bundle or from the system
being audited):

| Trust root | Used for |
|------------|----------|
| The notary's public signing key(s), pinned by the auditor | Root and head signatures. More than one key may be pinned, to cover a key rotation. Notary keys are ML-DSA-87. |
| The immudb server's public signing key, pinned by the auditor | The signed immudb state (immudb anchors only). |
| The verifier's own clock (`trusted_now`) | The retention floor, head freshness, and S3 Object Lock expiry. It MUST NOT come from the audited system. |
| The anchor's own storage guarantees | S3: that a COMPLIANCE-locked object version cannot be deleted or altered before its retain-until date. |

### What the adversary controls

The audit is designed to remain sound when the party being audited is hostile. The verifier assumes that the
adversary controls:

- the **bundle** (every byte of it, including the unsigned fields `proof.leaf_index`, `proof.offset`, `proof.notary_ts`,
  `root_id`, `requested_ids` and `anchor_refs`);
- the **notary proxy** that the completeness scan queries, and the notary's record store that sits behind it;
- the anchor's **mutable** objects: the head pointer (S3 `heads/<partition>.pb`, immudb `partition-N-latest`) and the
  immudb SQL discovery index. The head is **mutable but signed and replayable**: the verifier checks its signature and
  its freshness ([Signed head](#signed-head)), but an attacker can still replay an older, genuinely signed head. The SQL
  index is unsigned.

A compromised proxy can therefore only **omit** evidence, never forge it: everything the scan accepts from the proxy is
checked against a hash or signature that the anchor vouches for. Omission is exactly what the completeness scan is
designed to catch. The exception is `--skip-content`, which does not hash the stored record bytes: a record the proxy
reports as found is then believed as reported, so existence is attested but not proven.

### What each check proves

| Check | Proves | Does not prove |
|-------|--------|----------------|
| Leaf hash recomputed from the record's verbatim bytes, and Merkle inclusion under a signed root | The record's bytes are exactly what was sealed, at that position, in that batch. There is **no per-record signature**: the signed root is what authenticates every record beneath it. | That no other record was removed. |
| Root signature, and chain to the predecessor root | The root was produced by the holder of the notary key, and no root was removed from the chain between two verified roots. | That the roots were not all re-created by a holder of the notary key. |
| immudb or S3 anchor | The root was independently recorded outside the notary. On immudb, within a bounded delay of when it was sealed ([freshness](#immudb-freshness)); on S3, under Object Lock from the time it was written. | See residual risks. |
| Signed head and its freshness | That the partition's tip was attested by the holder of the notary key no more than `max_head_age` before `trusted_now`, so a tail withheld by rolling the head back is visible once the head is older than that. | A rollback or suppression younger than `max_head_age` ([residual risks](#residual-risks)). |
| Completeness scan | That, in the scanned window, every anchored root verifies, the chain of roots is unbroken, every leaf of every root matches a stored record, and no stored record has been altered. | Anything outside the window, roots hidden by a head replayed within `max_head_age`, or records that never reached the notary ([above](#what-the-evidence-proves)). |

An offline bundle can show that a record was not **modified**, but cannot show that another record was not
**deleted**: a static artifact cannot prove a negative about what else exists. A verifier therefore derives **no**
completeness verdict from a bundle's `tree_size` or from how densely its leaves cover a partition's offsets. That is
why completeness is a separate, online check against the anchor.

### Residual risks {#residual-risks}

These are properties of the design, not defects in the verifier. They are stated here so that an auditor can weigh
them.

- **Whoever holds the notary signing key can produce a self-consistent bundle.** Only an anchor that the notary
  cannot also rewrite makes such a bundle detectable. When `mpe audit bundle verify` exits 0 without a verified immudb
  anchor, it says `Anchoring: NOT ANCHORED`, and the S3 check is a *binding* check only (the object is not fetched).
  Use `mpe audit completeness` for an S3 anchor. Even against an immudb anchor, a holder of the notary key can forge a
  replacement for an old root with a backdated `notary_ts_to` and anchor it now; the [freshness bound](#immudb-freshness)
  limits the backdating to the window (24 hours by default), it does not remove the attack.
- **Replay or suppression inside the freshness window.** The head is signed and carries a refreshed `head_ts`
  ([Signed head](#signed-head)), so rolling the pointer back to an older head is a `stale-head` finding once that head is
  older than `max_head_age`. An attacker who can write the anchor store can still replay the newest head that is still
  fresh, or block new head writes, and so hide roots up to `max_head_age` old (24 hours by default) behind it. The
  window is the bound; the scan does not narrow it. It matters most for a short audit window: a head rolled back to
  before the window's start but still younger than `max_head_age` makes that partition look idle for a recent window
  (step 6), so an auditor of a recent window should set `max_head_age` just above the notary's head refresh interval
  plus the delay before a head reaches the anchor, instead of the default.
- **The notary key holder can sign any head.** Whoever holds the signing key can mint a fresh head for an older root.
  The signed head adds no trust root, so this is unchanged. Closing it, and the window above, needs an independent
  witness that neither the anchor writer nor the notary can also roll back.
- **Legitimate outages and decommissioned deployments look like rollbacks.** A notary that has been down,
  and a deployment that no longer runs, produce a head older than `max_head_age`. The auditor must widen
  `--max-head-age`, or pass `0` to disable the check explicitly, to scan such a window; the report then states that head
  freshness was not checked.
- **No consistency across reads on immudb.** Reads use `proveSinceTx: "0"` and the verifier saves no client state, so
  each read is proven only against the state it is returned with, not against any other read, within a run or between
  runs. Whoever holds the immudb server's signing key can present a different history to different reads.
- **Records that never reached the log** are outside the evidence entirely ([What the evidence proves](#what-the-evidence-proves)).
- **Time.** The verifier's `trusted_now` decides which absences are excused by retention. A verifier clock set into the
  future excuses deleted records; `mpe audit completeness` refuses a `--trusted-now` more than five minutes ahead of its
  own clock unless explicitly told otherwise.

## Formats {#formats}

The evidence formats are protobuf messages, defined in
[`protos/manetu/policyengine/notary/v1`](https://github.com/manetu/policyengine/tree/main/protos/manetu/policyengine/notary/v1)
(`crypto.proto`, `envelope.proto`, `evidence.proto`, `bundle.proto`). This page defines the rules that make the bytes
trustworthy; the `.proto` files define the field numbers and types.

| Message | Role |
|---------|------|
| `SignedEnvelope` | `payload_type`, an opaque `payload` and exactly one `Signature` (`alg`, `key_id`, `sig`). |
| `SignedRoot` | The payload of a root envelope: the signed fields of a batch root ([Roots](#roots)). |
| `SignedHead` | The payload of a head envelope ([Signed head](#signed-head)). |
| `VerificationBundle` | The `.mpeb` bundle: `BundledRecord`s, signed root envelopes and anchor references ([bundle schema](/reference/verification-bundle-schema)). |
| `BundledRecord`, `MerkleProof` | A record's verbatim bytes, leaf hash and inclusion proof. |
| `AnchorRef` (`ImmudbAnchor`, `S3Anchor`) | A root's reference to its external anchor. |

### Signed bytes are carried verbatim {#verbatim}

Protobuf serialization is not canonical: two encoders may produce different bytes for the same message. This
specification therefore **has no canonical encoding and never re-encodes signed data**:

- a signed payload (`SignedRoot`, `SignedHead`) is carried as opaque **bytes** inside a `SignedEnvelope`, never as a
  nested message, so re-encoding the envelope cannot disturb them;
- a record is carried as its verbatim `AccessRecord` bytes (`record_pb`), and hashed exactly as given;
- a root envelope is stored in the anchor, and bound by anchor references, as its serialized `SignedEnvelope` bytes,
  exactly as signed;
- the one structure that is hashed *as fields* rather than as carried bytes, the [positioned leaf](#positioned-leaf), has
  a fixed binary layout defined below.

A verifier MUST verify a signature over the exact payload bytes it received, and only then decode them.

## Cryptographic primitives {#primitives}

### Hash and hash agility

`HashAlgorithm` is one of `SHA_384` (the default) and `SHA_256`. `HASH_ALGORITHM_UNSPECIFIED`, and any value a
verifier does not know, MUST be rejected. Wherever a digest appears (leaf hashes, Merkle nodes, `root_id`,
`root_hash`, `prev_root_hash`, audit-path hashes, S3 content digests) it is computed with the `hash_alg` signed into the
root it belongs to, and its length is **`digest-len(alg)`**: 48 bytes for `SHA_384`, 32 bytes for `SHA_256`. A verifier
MUST check lengths against `digest-len(alg)`; it MUST NOT hard-code 32.

Three digests are deliberately *not* governed by the root's `hash_alg`:

| Digest | Always |
|--------|--------|
| `key_id` | SHA-384 ([below](#key-id)) |
| immudb's own hashes (HTree nodes, ALH, entry hash) | SHA-256, as immudb defines them |
| The S3 server-side object checksum | SHA-256, as S3 defines it |

"Raw digest" means the output bytes, not their hex or base64 text.

### Signatures

| Algorithm | Rule |
|-----------|------|
| ML-DSA-87 | Pure ML-DSA-87 (FIPS 204, `ML-DSA.Verify`), not HashML-DSA, with an **empty context string**. The signature is over the message bytes as given (the PAE), and is 4627 bytes. Signing is randomized, so two signatures over the same message differ and both verify. The notary's keys are ML-DSA-87; this is the only algorithm it emits and the only one a verifier accepts for notary keys. Ed25519, ML-DSA-44/65 and RSA keys are rejected. |
| ECDSA P-256 | Used **only** to verify immudb's signed state: the message is hashed with SHA-256 and the signature is verified over that digest. The signature is ASN.1 DER (`SEQUENCE { r INTEGER, s INTEGER }`), not the fixed-width `r‖s` form. |

The signature algorithm is **derived from the pinned public key's SubjectPublicKeyInfo**, never from data. The
`Signature.alg` field is informational and MUST agree with the key's type ([rule 3](#verifier-rules)).

The reference verifier uses Go's `crypto/mldsa` (Go 1.27 or later), which rejects malformed encodings. Domain
separation comes from the PAE, not from the ML-DSA context parameter, which stays empty.

### Key identifiers {#key-id}

`key_id = lowercase_hex(SHA-384(DER(SubjectPublicKeyInfo)))[0:16]`: the first 16 lowercase hexadecimal characters of the
SHA-384 of the key's DER-encoded SubjectPublicKeyInfo, whatever the root's `hash_alg`.

`Signature.key_id` is a **selector** for choosing among pinned keys. It is also bound inside the signed payload
(`SignedRoot.key_id`, `SignedHead.key_id`), so it cannot be relabelled after signing ([rule 4](#verifier-rules)). A
verifier MUST derive each pinned key's id itself, use the pinned key whose id matches, and fail if an envelope's id is
missing or matches no pinned key. Two different pinned keys that derive the same id are ambiguous and MUST be rejected.

### Signed envelope and PAE {#envelope}

The bytes that are signed are not the payload but its **Pre-Authentication Encoding**, which binds a domain tag and
the payload type, so that a root can never be replayed as a head, or either as a message from another system:

```
PAE(payload_type, payload) =
    "MANETU-NOTARY-v1"                      # 16 ASCII bytes, domain separation
 ‖  u64be(len(payload_type)) ‖ payload_type # payload_type as UTF-8 bytes
 ‖  u64be(len(payload))      ‖ payload
```

`payload_type` is `application/vnd.manetu.notary.root.v1` for a root and `application/vnd.manetu.notary.head.v1` for a
head. The signature is over `PAE(payload_type, payload)`, with the key selected by `Signature.key_id`.

An envelope carries **exactly one** signature. An envelope with none, or more than one, is rejected.

### Verifier rules {#verifier-rules}

A verifier MUST apply these rules. Rules 1 to 5 govern every `SignedEnvelope`; 6 and 7 govern a bundle or a chain.

1. **The key is selected by `key_id`** among the pinned keys. An envelope whose `key_id` matches no pinned key is
   rejected.
2. **The algorithm comes from the pinned key's SPKI, never from data.**
3. **A `Signature.alg` that disagrees with the key's type is rejected.**
4. **The payload's signed `key_id` MUST equal the envelope's `Signature.key_id`.**
5. **An unknown `format_version` (only `2` is defined) and any `*_UNSPECIFIED` enum value are rejected.** A bundle
   whose `schema_major` is not `1` is refused before any rule applies; a greater `schema_minor` is accepted, since minor
   versions are additive.
6. **`hash_alg` MUST NOT be mixed within a chain** (nor within a bundle): every root and record considered together uses
   the same algorithm.
7. **A record id that occurs at more than one position** is **informational** when every occurrence has the same leaf
   hash (an at-least-once producer retry), and an **anomaly** that fails verification when the leaf hashes differ. The
   anomaly's counter-example is the set of conflicting leaves.

The reference verifier applies the envelope checks in this order, and names the first failure:

| Failure | Meaning |
|---------|---------|
| `malformed` | The envelope, or its payload after a good signature, does not decode. |
| `unknown-payload-type` | `payload_type` is neither the root nor the head type, or is not the type the caller accepts. |
| `signature-count` | The envelope does not carry exactly one signature. |
| `unspecified-enum` | `Signature.alg` is unspecified or unknown. |
| `unpinned-key-id` | `key_id` matches no pinned key (rule 1). A verifier SHOULD report a bundle whose only problem is a root that names such a key as *cannot verify* (distinct from tampering: after a key rotation a retired key's roots look like this) and MUST NOT report it as verified. A signature that names no `key_id` is malformed and fails. |
| `alg-mismatch` | `Signature.alg` disagrees with the key's type (rule 3). Unreachable while ML-DSA-87 is the only algorithm. |
| `bad-signature` | The signature does not verify over the PAE. |
| `unknown-format-version` | The payload's `format_version` is not 2 (rule 5). |
| `unsupported-hash-alg` | The payload's `hash_alg` is unspecified or unknown (rule 5). |
| `key-id-mismatch` | The payload's `key_id` differs from the envelope's (rule 4). |

The payload is decoded only after the signature verified.

## Records, leaves and Merkle trees {#records-and-merkle}

### Record leaf hash

```
leaf_hash = digest(hash_alg, record_pb)        # record_pb: the AccessRecord bytes, verbatim; digest-len(hash_alg) bytes
```

`record_pb` is hashed exactly as carried. The record's own `metadata.id` (`AccessRecord` field 1, then its field 3) MUST
equal the `BundledRecord.record_id`; a verifier reads it with a minimal protobuf wire walk of those two fields and MUST
treat a mismatch, or an unreadable `record_pb`, as tampering.

**A record has no signature of its own.** It is proven by its leaf hash plus a Merkle inclusion proof under a signed
root. That is sufficient: the root's signature covers `root_hash`, and `root_hash` commits to every leaf.

### Positioned leaf {#positioned-leaf}

Each leaf in a batch's Merkle tree is not the bare `leaf_hash` but a hash that also binds the record's *position* and its
*id*, so that a record that is dropped, substituted, reordered or relabelled fails inclusion against the signed root even
though its own hash still matches:

```
positioned_leaf = digest(hash_alg,
      u32be(partition)       # SignedRoot.partition
   ‖  i64be(offset)          # MerkleProof.offset: the record's source offset within the partition
   ‖  u64be(leaf_index)      # MerkleProof.leaf_index: 0-based position in the batch's tree
   ‖  i64be(notary_ts)       # SignedRoot.notary_ts_to
   ‖  leaf_hash              # digest-len(hash_alg) raw bytes
   ‖  u32be(len(id))         # the byte length of the id below
   ‖  id )                   # the record id: UTF-8, the AccessRecord metadata.id (BundledRecord.record_id)
```

The layout is fixed binary: 4 + 8 + 8 + 8 bytes of header, the leaf hash, then the length-prefixed id. The leaf hash has a
fixed length per `hash_alg` and the id is length-prefixed, so the encoding is unambiguous. `i64be` is the two's-complement
big-endian encoding. `partition` and `notary_ts` always come from the **signed** root; `offset`, `leaf_index` and the id come
from the (unsigned) proof or leaf row, and are protected because they are hashed into the leaf. A zero-length id is encoded
as `u32be(0)` with no id bytes.

This layout is `format_version` 2. `format_version` 1 had no trailing `u32be(len(id)) ‖ id`, so its leaves, and therefore
its roots, differ: version 1 evidence is rejected as `unknown-format-version` and never reaches the Merkle check. Any change
to a signed layout MUST change `format_version`, so that an older verifier refuses the evidence by name instead of
reporting it as tampered.

`notary_ts_to` is the instant the notary sealed the batch. It is the value used for the positioned leaf, for ordering,
for the retention floor and for anchor keys. `notary_ts_from` is signed and carried, and no verifier rule depends on it.

### Tree construction

Let the batch's leaves, in `leaf_index` order, be `positioned_leaf[0..n-1]`.

```
level0[i]   = digest(hash_alg, 0x00 ‖ positioned_leaf[i])
node(L, R)  = digest(hash_alg, 0x01 ‖ L ‖ R)
```

Each level pairs adjacent nodes left to right. If a level has an **odd** number of nodes, the last node is **promoted to
the next level unchanged** (RFC 6962 §2.1; there is no duplication of the last leaf and no hashing of a lone node).
Repeat until one node remains: that is `root_hash`.

### Inclusion proof

`MerkleProof.audit_path` lists, from the leaf upward, the sibling at each level where the node has one. A promoted node
has no sibling and contributes **no** step. Each step is `{hash, side}`: `RIGHT` means `cur = node(cur, sibling)`,
`LEFT` means `cur = node(sibling, cur)`. `SIDE_UNSPECIFIED`, and any other value, MUST be rejected. After the last step,
`cur` MUST equal the signed `root_hash`.

A verifier MUST also check, before hashing:

- `proof.partition` equals the signed root's `partition`, and `proof.notary_ts` equals its `notary_ts_to`;
- `proof.offset` lies in the root's covered range: `from_seq <= offset <= to_seq`;
- `0 <= leaf_index < tree_size` (so a heartbeat root, with `tree_size` 0, holds no record), and `tree_size` is at most 2^62 (a larger value is rejected as implausible; this keeps every index within a signed 64-bit integer);
- `leaf_hash` and every sibling are exactly `digest-len(hash_alg)` bytes;
- the path has exactly the number of steps the tree shape dictates, and each step's `side` is the one `leaf_index` and
  `tree_size` imply:

  ```
  steps = 0; idx = leaf_index; size = tree_size
  while size > 1:
      if not (size is odd and idx == size - 1):   # this node has a sibling at this level
          steps += 1                              # side = RIGHT if idx is even, LEFT if idx is odd
      idx  = idx // 2
      size = (size + 1) // 2
  ```

- the path has at most 64 steps. This is a cheap bound applied before any path hash is examined or hashed; the real limit is tighter,
  since `tree_size` is at most 2^62 and so no valid path has more than 62 steps, and the exact length is fixed by the
  shape rule above.

Neither the length nor the side check is what makes the proof sound; that is the fold reaching the signed root.
`leaf_index` and `offset` are not signed, but they are hashed into the positioned leaf, so a proof for any other
position cannot reach the root either.

### Covered range and tree size {#covered-range}

A root's `from_seq` and `to_seq` are the first and last source offsets the batch spans, and `tree_size` is the number of
leaves. They are **not** required to agree: offsets that carry no record are normal, so a range can span more offsets
than there are leaves. The reference verifier enforces the following, and nothing more:

- a record's `offset` lies within its root's `[from_seq, to_seq]`, and its `leaf_index` is below `tree_size`
  (bundle verification);
- consecutive roots do not overlap ([Ordering and offsets](#ordering));
- the completeness scan counts the span beyond `tree_size` as `Non-leaf offsets (informational)` and never raises a
  finding for it.

A verifier MUST NOT infer deletion from a gap between `tree_size` and the covered range. Each root commits to its own
leaves, and the `prev_root_hash` chain commits to the set of roots, so deleting a record changes a Merkle root and
deleting a root breaks the chain, neither depending on how dense the offsets are.

## Roots {#roots}

### Signed root fields

A root is a `SignedRoot` serialized once, signed as produced, and carried verbatim as the `payload` of a root envelope.
All of its fields are signed:

| Field | Meaning |
|-------|---------|
| `format_version` | MUST be `2`. |
| `hash_alg` | The hash algorithm for every digest in this root and its records. |
| `key_id` | The signing key's id; MUST equal the envelope's `Signature.key_id` ([key id](#key-id)). |
| `root_id` | The identifier under which the root is anchored ([below](#root-id)). |
| `root_hash` | Merkle root of the batch. `digest-len(hash_alg)` bytes. For a heartbeat it is not a Merkle root of any leaves; a verifier checks only its length. |
| `tree_size` | Number of leaves. 0 for a heartbeat. |
| `partition` | Partition number. |
| `partition_count` | Number of partitions when the root was sealed. Because it is signed, removing a whole partition is detectable. |
| `from_seq`, `to_seq` | First and last source offsets the batch spans (endpoints only). |
| `prev_root_id`, `prev_root_hash` | The partition's previous root; empty for the first (genesis) root. When `prev_root_id` is set, `prev_root_hash` MUST be `digest-len` bytes. |
| `notary_ts_from`, `notary_ts_to` | Epoch milliseconds around the sealing of the batch. `notary_ts_to` is the sealing instant used throughout this specification. |
| `retention` | A `RetentionPolicy`: `mode` `RETAIN_ALL` or `RELATIVE` with an ISO 8601 `duration`. See [Retention](#retention). |

The anchor stores the verbatim `SignedEnvelope`, so a root can be verified from the anchor and a pinned key alone.

### `root_id` {#root-id}

`root_id` is the identifier under which a root is anchored. It is deterministic:

```
root_id = base64url_no_padding( digest(hash_alg, kind ‖ u32be(partition) ‖ u64be(from_seq) ‖ u64be(to_seq)) )
kind    = ASCII "batch"      when tree_size > 0
        = ASCII "heartbeat"  when tree_size = 0
```

`kind` is a discriminator so that a heartbeat can never collide with a batch whose range happens to be numerically
identical. Because `tree_size`, `partition`, `from_seq` and `to_seq` are signed, a verifier recomputes `root_id` from
every signed root and MUST treat a mismatch with the id the root is filed under (a bundle's `signed_roots` key, an
anchor key) as tampering.

### Heartbeat roots

After the last batch, an idle partition seals one root with `tree_size` 0; it does not emit more while it stays idle (liveness then comes from the [head refresh](#signed-head-obligations)). It is chained and signed like any other root, and its
`from_seq` and `to_seq` both re-assert the predecessor's `to_seq` rather than advancing it. A heartbeat holds no leaves;
a record cannot be proven under one.

A partition that has not sealed any batch yet signs a **never-sealed heartbeat**, whose `from_seq` and `to_seq` are both
2<sup>64</sup>−1: the offset −1 carried as an unsigned value, because 0 is a real offset that a root can cover. The partition's
first batch chains to it and starts at its own, ordinary `from_seq`.

### Ordering and offsets {#ordering}

Within a partition, roots are ordered by `notary_ts_to`, which strictly increases along the chain. For a root `cur` and its
predecessor `prev` a verifier MUST check, on every chain link it can see (both roots are signed):

1. `cur.prev_root_hash == prev.root_hash`, and `prev_root_hash` is present;
2. the same `partition`;
3. `notary_ts_to` strictly increases;
4. `cur.from_seq > prev.to_seq`, with two exceptions: a heartbeat (`tree_size` 0) MUST instead have
   `from_seq == to_seq == prev.to_seq`, and a root whose predecessor is a never-sealed heartbeat is exempt, because no
   offset precedes it.

A root has at most one successor: if two roots in the bundle name the same `prev_root_id`, the chain has **forked**, and a
verifier MUST fail the chain whether or not the predecessor is in the bundle. Only the holder of the signing key can sign
both branches.

Three more rules hold per partition, over the roots in the bundle, and need no link between the roots they compare. A
verifier MUST fail the chain on any of them, whether or not any predecessor is in the bundle and whatever `--require-chain`
says:

- **One genesis.** At most one root has an empty `prev_root_id`, and it MUST be the earliest root of the partition by
  `notary_ts_to` (ties by root id). A second root with no predecessor is a second genesis: the chain was started over.
- **No overlapping ranges.** The `[from_seq, to_seq]` ranges of the roots that sealed records (`tree_size` > 0), compared as
  unsigned integers, MUST NOT overlap. An offset belongs to exactly one root.
- **One root per position.** A `(partition, offset)` is sealed into exactly one root. If records in the bundle show the same
  position under more than one root id, every still-verified record at that position is **tampered**, even when their leaf
  hashes are identical: the signed roots disagree about what the position holds. A producer retry lands at a new offset, so
  it never triggers this rule.

A *forward jump* in offsets is not an anomaly (see [Covered range](#covered-range)); an overlap or regression is.

Roots are processed in order of `from_seq` (ties by root id), so the outcome never depends on map iteration order.

## Retention {#retention}

An operator may delete records after a retention period. A verifier must tell an authorized deletion from tampering. The
policy is signed into every root.

### Duration

`retention.duration` is an ISO 8601 duration, converted to a **fixed number of milliseconds** (it is not calendar arithmetic):

```
grammar:   P [nY] [nM] [nW] [nD] [T [nH] [nM] [nS]]        # n = one or more digits; at least one component; no fractions or signs; a T must be followed by at least one of H, M, S

1 Y = 365 days                       = 31,536,000,000 ms
1 M = 30.4375 days (365.25 / 12)     =  2,629,800,000 ms      (the month before the T)
1 W = 7 days
1 D = 86,400,000 ms
1 H, 1 M (after the T), 1 S = 3,600,000 ms, 60,000 ms, 1,000 ms
```

A verifier that uses calendar months will compute a different floor than the notary and disagree near a boundary. A
duration that overflows a signed 64-bit integer is an error.

### Floor

```
retention absent, or mode RETAIN_ALL:   floor = 0
mode RELATIVE:                          floor = trusted_now_ms - duration(P)
MODE_UNSPECIFIED, any other mode, or an unparsable duration:   ERROR, fail closed
```

A root's `notary_ts_to` MUST be positive; otherwise its floor is unusable and the check fails. A root with `notary_ts_to >= floor` is **inside** its retention period, so every record in it MUST be present. A root with
`notary_ts_to < floor` is **authorized-absent**: a missing record there is expected deletion, not tampering.
The authorization always comes from the verifier comparing the signed policy with its own clock; the notary's own
claim about whether an absence is authorized is ignored.

For a set bundle the floor is evaluated once, using the root with the smallest `notary_ts_to` and that root's own policy.
The result describes the oldest root only and never fails a bundle; a newer root under a different policy is not
evaluated against the clock. The mode and duration of every root's policy must still be valid: an unspecified mode or an
unparsable duration on any root is the same error as on the oldest.

## immudb anchor {#immudb-anchor}

An immudb anchor stores each root as one key-value entry and publishes signed database states. Verifying a root's
anchor is four independent checks and a freshness bound, all of which MUST pass. The `ImmudbAnchor` message carries the
material; this section defines the byte layouts.

### 1. The entry

The notary writes one transaction per root with a single plain key-value entry (no metadata):

```
key   = root_id                                   (immudb stores it with a 0x00 prefix: "\x00" ‖ root_id)
value = the serialized SignedEnvelope of the root, verbatim
```

The HTree leaf immudb computes for this entry is `entry_hash`. It is SHA-256, as immudb defines it:

```
value_hash  = SHA-256( 0x00 ‖ value )
inner       = SHA-256( u16be(0) ‖ u16be(len(key)) ‖ key ‖ value_hash )      # key includes the 0x00 prefix; the 0 is the metadata length
entry_hash  = SHA-256( 0x00 ‖ inner )
```

A verifier MUST **recompute** `entry_hash` from the bundle's own `root_id` and the bundle's signed-root envelope bytes,
and compare it with `ImmudbAnchor.entry_hash`. This is what ties a genuine immudb entry to *this* bundle.

### 2. Inclusion in the transaction (HTree)

`tx_eh` is the root of the HTree over the transaction's entries. The entry is always index 0, so **every sibling is a
right sibling**. The notary writes single-entry transactions (`tx_nentries` 1), for which `inclusion_proof` is empty and
`entry_hash` MUST equal `tx_eh`; a larger `tx_nentries` requires the proof:

```
cur = entry_hash
for sib in inclusion_proof:  cur = SHA-256( 0x01 ‖ cur ‖ sib )
require cur == tx_eh
```

The proof MUST have exactly ceil(log2(`tx_nentries`)) siblings (none when `tx_nentries` is 1), at most 64, and every sibling
MUST be 32 bytes; any other length MUST fail. An empty proof with `tx_nentries > 1` means the proof was stripped and MUST
fail. This walk is correct only for index 0; do not reuse it for other leaves.

### 3. The accumulator hash (ALH)

`tx_hash` is immudb's ALH, which commits to this transaction and, through `tx_prev_alh`, to all earlier ones. It is
**recomputed**, never trusted:

```
innerHash = SHA-256(
    i64be(tx_ts) ‖ u16be(tx_version) ‖
    ( version 0:  u16be(tx_nentries)
      version 1:  u16be(len(metadata)) ‖ metadata ‖ u32be(tx_nentries) ) ‖
    tx_eh(32) ‖ i64be(tx_bl_tx_id) ‖ tx_bl_root(32) )

tx_hash   = SHA-256( u64be(tx_id) ‖ tx_prev_alh(32) ‖ innerHash )
```

`metadata` is the transaction header's metadata, which is empty for every transaction the notary writes and is not
carried in the anchor, so a verifier uses the empty string. An anchor's `tx_version` MUST be 1: the entry hash above is
defined for version 1 only, and it is the version the notary's transactions use. (The version 0 form of the header hash is
given for completeness and has conformance vectors.) `tx_eh`, `tx_bl_root` and `tx_prev_alh` MUST be 32 bytes. `tx_id` MUST be greater than 0, and `tx_id` and `tx_bl_tx_id` MUST fit a signed 64-bit integer. `database` MUST be non-empty. A state signature that cannot be checked because of any of these fails the anchor.

### 4. The signed state

immudb signs its state as the payload

```
payload = u32be(len(db)) ‖ db ‖ u64be(tx_id) ‖ tx_hash
```

where `db` is `ImmudbAnchor.database` and `tx_hash` is the raw ALH. The signature (`state_signature`) is verified with
the **pinned immudb public key** (the SPKI PEM of the public half of the server's signing key), under the rules in
[Signatures](#primitives): immudb's own signer is ECDSA P-256 over SHA-256 with an ASN.1 DER signature. `state_pubkey` in
the anchor is the server's own echo of its key; it is advisory and MUST NOT be used as a trust root.

A signed state proves that *some* state was signed by that server. Checks 1 to 3 are what tie it to this root.

The immudb signing key identifies a **server**, not a database. A verifier SHOULD be told which database to expect
(`--expect-immudb-database`); otherwise an anchor written to a different database on the same server also verifies.

A partial anchor (any of the four checks skipped because its material is absent) is a **failure**, never a pass.

### Freshness {#immudb-freshness}

Checks 1 to 4 show that a genuine, signed immudb entry holds this root. They do not show *when* it was written: a holder of the
notary signing key could sign a replacement for an old root, backdate its `notary_ts_to`, and anchor it today. Every proof would
still verify. So, once checks 1 to 4 have all passed, a verifier MUST also compare the two timestamps it can now trust:
`tx_ts` (whole seconds, bound by the signed ALH in check 3) and the root's signed `notary_ts_to` (milliseconds):

```
delta = tx_ts * 1000 - notary_ts_to                      # int64; tx_ts and notary_ts_to MUST both be >= 0
require  -5 minutes  <=  delta  <=  max_anchor_delay
```

- A `delta` below -5 minutes means the transaction predates the root it holds. The notary and the immudb server keep their own
  clocks, so a few minutes of skew is allowed; more is impossible for an honest anchor.
- `max_anchor_delay` defaults to **24 hours**. An anchor outage can delay writing a root for as long as it lasts, so
  a root can honestly be anchored long after it was sealed, and a verifier MUST let the auditor raise the limit
  (`--max-anchor-delay`) or turn the check off (`0`). A limit is never silently disabled: only an explicit value does that.
- A negative `tx_ts` or `notary_ts_to` is a failure, never a pass.
- A failure is an anchor failure like any other: exit 1 for `mpe audit bundle verify`, an `anchor-proof` finding for the completeness scan.
- The bound applies to immudb only. An S3 root is held under Object Lock, whose retention is set when the object is written.

## S3 / WORM anchor {#s3-anchor}

### Offline binding

`S3Anchor.content_digest` is `digest(S3Anchor.digest_alg, serialized signed-root envelope)`: the digest of the exact
envelope bytes the object holds. It is a pure function of the bundle's own signed root, so a verifier recomputes it and
compares. `digest_alg` is not signed, so it MUST equal the `hash_alg` signed into the root; a verifier rejects an anchor
that names any other algorithm.

The anchor's location fields are unsigned too, so a verifier does not believe them:

- `key` MUST equal `roots/<partition>/<notary_ts_to as 19 zero-padded digits>-<root_id>.pb`, derived from the signed root.
- `version_id` MUST be present, because a reader must fetch that exact version.
- `bucket` is not derivable, since the signed root does not name one. A verifier SHOULD let the auditor pin the expected
  bucket (`--expect-s3-bucket`) and, when it is not pinned, say so. Without a pin the bucket is whatever the bundle says.

A verifier MUST NOT offer a fetch command for an anchor that fails these checks. A passing check shows that the reference
is *consistent* with the bundle; it does not show that the object exists, because anyone can attach an `S3Anchor` to a
genuine root. Only fetching the object does that (the completeness scan does). A verifier therefore reports a passing
offline check as **consistent**, never as verified.

Because an offline check can never show existence, a verifier SHOULD NOT let it satisfy a *required* s3 anchor by itself:
whoever builds a bundle can attach a consistent anchor to an object that was never written. `mpe audit bundle verify`
therefore exits 1 for a required s3 anchor that is only consistent, unless the auditor passes
`--accept-s3-consistency-only` to say they will confirm existence another way (the printed fetch command, or the
completeness scan). The flag accepts consistency and nothing less: an absent anchor or one that does not bind still fails.

### What the notary writes

| Object | Key | Body | Lock |
|--------|-----|------|------|
| Root | `roots/<partition>/<notary_ts_to as 19 zero-padded digits>-<root_id>.pb` | the serialized root `SignedEnvelope`, verbatim | COMPLIANCE Object Lock |
| Head | `heads/<partition>.pb` | the serialized head `SignedEnvelope`, verbatim: the [signed head](#signed-head) | none |

- A root object carries a server-side `x-amz-checksum-sha256` header. Its COMPLIANCE retain-until date is
  `notary_ts_to + duration(P)` for a `RELATIVE` policy. A `RETAIN_ALL` root has no date derived from its
  policy, so it is protected by an indefinite legal hold, and may also carry a COMPLIANCE date; a verifier
  accepts either while active.
- The key orders roots by `notary_ts_to`, so a time window is a key range. The 19-digit zero padding makes lexical order equal numeric order.
- A COMPLIANCE lock stops a *version* being deleted or overwritten, but not a *new version* being written over the key, so a reader MUST
  fetch the exact `version_id` and not the latest version.
- The head lives under its own `heads/` prefix, outside `roots/`, so root enumeration never meets it. It is **signed but not locked**.
- A **delete marker** on a root object hides it from the listing a scanner walks and is not prevented by Object Lock. The scan lists object
  versions for this reason (see [findings](#finding-kinds): `anchor-delete-marker`).

## immudb storage layout {#immudb-layout}

What the completeness scan reads from immudb, through immudb's REST gateway (every path under `/api`):

| Purpose | Call |
|---------|------|
| Authenticate | `POST /api/login` with the user name and password each base64-encoded. The reply carries a `token` used as the bearer token afterwards. |
| Select database | `GET /api/db/use/<database>` for any database other than `defaultdb`. |
| Read a root, or a head pointer, with proof | `POST /api/db/verifiable/get` with `{"keyRequest": {"key": "<base64 key>"}, "proveSinceTx": "0"}`. The reply carries the entry value, the transaction header and the signed state used by [immudb anchor](#immudb-anchor). A missing key is reported as HTTP 404 or an error message ending `key not found`. |
| Discover roots in a time range | `POST /api/db/sqlquery`, below. |

Keys: a root is stored under its `root_id`; the head of partition `N` is stored under `partition-N-latest`, and its value is the
serialized head `SignedEnvelope`, as for S3 `heads/<partition>.pb`. The key is rewritten on every refresh.

The **discovery index** is an ordinary SQL table the notary maintains:

```sql
notary_root_index (
    partition_id  VARCHAR[64],     -- the partition number as a string
    notary_ts_to  INTEGER,
    root_id       VARCHAR[128],
    PRIMARY KEY (partition_id, notary_ts_to, root_id)
)
```

The scan lists a window with `SELECT notary_ts_to, root_id FROM notary_root_index WHERE partition_id = @partition_id AND notary_ts_to >= @from_ts AND notary_ts_to < @to_ts ORDER BY notary_ts_to, root_id LIMIT 1000`,
paging on the composite key `(notary_ts_to, root_id)`, and finds the first root at or after a time with the same query and `LIMIT 1`. SQL values arrive as `{"s": "<string>"}` or
`{"n": "<decimal string>"}`.

**The index is untrusted.** It is unsigned and can be edited. The scan never believes a row: each listed root is fetched with a proof and verified,
and a row that is missing is recovered by following the signed `prev_root_id` chain backwards.

## Notary proxy API {#notary-proxy-api}

The completeness scan needs two things that the anchor does not hold: a root's list of leaves, and whether each record still exists in the notary's
store. It gets them from the notary's read-only proxy, authenticated with the deployment's normal API authentication
(sent as an `Authorization` header). The proxy is **untrusted**; every value it returns is checked against anchor-verified data. These two
endpoints return newline-delimited JSON; the base64 fields use the alphabets named below.

**Busy proxy.** Either endpoint may answer HTTP `503` with a `Retry-After` header (a number of seconds, or an HTTP date) while the proxy is
temporarily unable to serve. Both endpoints are read-only, so a client can repeat a request. `mpe audit completeness` retries a `503`, and only a
`503`, up to 5 attempts in all: it waits the advertised time before each retry (at most 30 seconds, and 1 second when the header is missing or
unusable), then fails the scan with the status. Any other non-`200` status fails the request at once. A scan issues many requests (one `/leaves`
per root, one `record-existence` per 1,000 ids), so an implementation should retry in the same way: a single refusal would otherwise abort a long scan.

### `GET /api/v1/notary/leaves?root_id=<root_id>`

Returns NDJSON: one JSON object per line, one line per leaf of that root. At most 10,000 rows (a larger root is an error, not truncated).

```json
{"id": "<record id>", "seq": 104, "leaf_index": 7, "leaf_hash_b64": "<base64url, no padding: the leaf_hash, not the positioned leaf>"}
```

Rows are not guaranteed to arrive in order. `seq` is the source offset (`MerkleProof.offset`). `leaf_index` values MUST be the dense
sequence `0..n-1`, and each `leaf_hash_b64` MUST decode to exactly `digest-len(hash_alg)` bytes. The verifier rebuilds each positioned leaf from
`partition`, `seq`, `leaf_index`, the root's `notary_ts_to`, the leaf hash and the row's `id`, recomputes the root, and requires it to equal the anchored `root_hash`.

### `POST /api/v1/notary/record-existence`

Request body: `{"ids": ["<record id>", ...], "skip_content": false}`. At most 1,000 ids per request. Returns NDJSON, one row per requested id, normally in request order (a verifier accepts any order, and treats an unrequested or repeated row as an anomaly):

```json
{"id": "...", "found": true,  "leaf_hash_b64": "<base64url, no padding>", "record_pb_gz": "<base64 (standard) of gzip(record_pb)>"}
{"id": "...", "found": false, "authorized_absent": true}
```

- `record_pb_gz` is omitted when `skip_content` is true, and may be absent if the stored bytes are unavailable. It is **standard** base64, not base64url.
- `authorized_absent` is the proxy's opinion and is **ignored**. The verifier decides authorization itself (see [Retention](#retention)).
- A reply is a stream, so HTTP 200 does not mean it is complete: the verifier reconciles the rows with the ids it requested.
- Errors are HTTP 400 or 500 with `{"error": "..."}`.

### `GET /api/v1/notary/public-key`

Returns the notary's current ML-DSA-87 public key as PEM. The completeness scan does not call it. A key fetched from a live
service is not a trust root: pin the key out-of-band, as [Trust Model](#trust-model) requires, and use this endpoint only as a
convenience to retrieve a key you then verify by other means (for example its key id).

## Completeness scan {#completeness-algorithm}

The scan proves the negative that a bundle cannot: that nothing sealed was removed from a window. It treats the **anchor as the authority** for which roots exist, and
checks everything else against it. For each partition, over the window `[from, to)` in `notary_ts_to` (end exclusive):

1. **Enumerate roots from the anchor.** S3: list keys `roots/<p>/` from `<from as 19 digits>` up to `<to>`; any key in that range that is not a well-formed
   root key is a `listing-mismatch` finding, and enumeration of that partition stops there. immudb: page the discovery index, but never trust it (see [immudb storage layout](#immudb-layout)); recover roots the index omits by walking
   `prev_root_id` backwards, with a step limit and a cycle guard. The listing must ascend by `notary_ts_to`; roots that share a value are taken in chain order, and a decrease is a `chain` finding. Hash algorithms must not be mixed along the chain. On immudb, a predecessor that a signed root's `prev_root_id` names but the verified store lacks is a `chain` finding on the naming root, and so is an index row for a root that the signed `prev_root_id` chain never passes through.
2. **Verify each root's signature, and its chain link.** The anchored root is a signed envelope, so no request to the audited system is needed: apply [rules 1 to 5](#verifier-rules). A root with no
   signature, a signature that does not verify, a `key_id` matching no pinned key, a payload that fails the envelope rules, or an object that is not a serialized envelope at all is a `root-signature` finding, and the scan goes on to the next root. A root's `prev_root_hash` MUST equal the previous
   enumerated root's `root_hash`, and its `notary_ts_to` MUST strictly exceed the predecessor's (an equal or lower value is a `chain` finding, as in the [chain ordering rules](#ordering)); two roots that name the same predecessor are a fork and also a `chain` finding; the predecessor of the first root in the window is fetched and checked too (the *leading edge*), so roots deleted at the start of the
   window are caught. A root listed in a place its signed fields contradict (the wrong partition, or a key whose timestamp differs from the root's `notary_ts_to`) is a
   `listing-mismatch` finding.
3. **Verify each root's anchor proof.** immudb: the four checks and the freshness bound of [immudb anchor](#immudb-anchor). S3: re-fetch the object pinned to the version first read, and require
   that its server-side SHA-256 checksum matches the bytes, that the bytes are exactly the signed-root envelope being verified, and that the object is under active WORM
   protection: COMPLIANCE mode with a retain-until date later than `trusted_now`, or, for a `RETAIN_ALL` root only, an active legal hold.

   *Expired locks.* A `RELATIVE` root's retain-until equals the instant its retention floor reaches it. When `trusted_now` is past that date and every other check passed,
   the lapsed lock is the expected end of provider protection, not tampering: the scan records an informational note (`WORM expired; provider-unprotected`) and no finding. This
   applies only when the root's own floor has also passed. These are `anchor-proof` findings: an expired lock on a root still inside its floor, an expired lock on a
   `RETAIN_ALL` root with no active legal hold, an unusable policy, and a missing or non-COMPLIANCE lock (unless a `RETAIN_ALL` root holds an active legal hold).
4. **Check offset ordering** across the enumerated roots (see [Ordering and offsets](#ordering)). Overlap or regression is a `contiguity` finding, and so is a covered range the scan cannot represent as an offset range (the check is never skipped for it); a forward jump is
   counted and reported as `Non-leaf offsets (informational)`.
5. **Check the head and the tail.** Parse the head with the [head parser](#signed-head-verification) and run its checks, in order. A head that fails
   check 1 or 2, or cannot be parsed, is an `anchor-head` finding, is treated as malformed, and is not used for the tail. A head that fails check 4 is a `stale-head` finding but is still
   authentic, so it is still used for the tail. Then cross-check the head against the signed root it names, whether or not it falls inside the window (a missing root, bad signature, or
   disagreeing `to_seq` / `notary_ts_to` / `root_hash` / `hash_alg` is an `anchor-head` finding; the scan continues). Only the tail comparison depends on the window: if the head's `notary_ts_to` falls inside it,
   an enumerated tail *older* than the head means roots were withheld (`tail-truncation`). The pointer lags the root it names, so a last root *newer* than the head is ordinary and never a finding.
   The **trailing-edge check** runs whenever a root is listed at or after the window's end, wherever the head lies (for a closed-period audit the head lies after the window): locate the first root at or after the window's end,
   verify its signature and proof, and walk it back through `prev_root_id` to the root before the window's end. That root must be the last enumerated root (or, if nothing was
   enumerated, precede the window's start); otherwise roots at the end were withheld (`tail-truncation`, or `partition-coverage` if the window was emptied). The walk follows signed
   links, so an index that hides the first root after the window only lengthens the walk. The head is only a fallback starting point, used when no root is listed at or after the window's end and the head lies at or after it. A head *older* than the listed roots, or a last enumerated root *newer* than the head, is ordinary lag and never a finding. A partition that has roots but no head is a `missing-head` finding.
6. **Check partition coverage.** The scanned partition set comes from the signed `partition_count` of verified roots (or from `--partitions`). A partition with no roots in the
   window is idle only if its own head confirms it, which requires the head to **verify** (checks 1 and 2 of [Signed head](#signed-head-verification)); otherwise it is a `partition-coverage` finding. Only roots whose signature verified contribute a `partition_count`.
   With `--partitions`, a requested partition that has no roots and no head is judged against the `partition_count` signed into the root that partition 0's verified head names (that root must itself verify and match the head): below that count it is a `partition-coverage` finding (a whole-partition drop), and at or above it the partition has never anchored, which is reported as a note. If no verified `partition_count` can be obtained, the scan ends with exit 3 rather than treating the partition as never anchored. The one exception is a head root that is itself unusable while partition 0 is among the requested partitions: the scan of partition 0 then reports that problem as a finding.
7. **Check batch density.** For every non-heartbeat root, fetch its leaves from the proxy, recompute the positioned leaves and the Merkle root, and require equality with the
   anchored `root_hash`. A mismatch is a `batch-density` finding.
8. **Check record existence and content.** For every leaf, ask the proxy whether the record exists, and:
   - reconcile the reply with the ids requested: a missing row is a `record-existence` finding; an unrequested or duplicate row is an `existence-response` finding;
   - require each found row's `leaf_hash_b64` to equal the anchor-verified leaf hash for that record (a difference is an `existence-response` finding);
   - unless content checking is skipped, gunzip `record_pb_gz` (decompressed size limit 16 MiB), compute the digest of the raw bytes under the root's `hash_alg` **itself**, and require it to equal the
     anchor-verified leaf hash. A mismatch, or bytes that are missing, undecodable or oversized, is a `record-content` finding;
   - decide whether an absence is authorized by [Retention](#retention): absent inside the floor is a `record-existence` finding; absent below the floor is authorized.

   Each leaf is verified by `leaf_index`. Leaves that share an id **and** a leaf hash are checked once and reported as an informational note (a benign producer retry, [rule 7](#verifier-rules)); leaves that
   share an id but have different hashes are a `record-existence` finding naming every index, since one stored record cannot account for them all.

On an S3 anchor the scan also lists **object versions** for each partition's window and raises `anchor-delete-marker` for any delete marker on a root object. If the credentials may not
list versions the scan carries on and prints a note that the check was skipped; that note is not a finding.

### Outcomes

- Exit 0: a clean scan. Exit 2: one or more findings. Exit 3: a configuration or infrastructure failure. A finding is always exit 2, even if the scan later fails or is interrupted (the
  report is then marked aborted and its counts are lower bounds).
- A response larger than the memory budget, a head pointer that cannot be read at all (a transport, authentication or server error; one that is read but malformed or unauthentic is an `anchor-head` finding), a walk that exceeds its step limit or finds a cycle on immudb enumeration, or an unusable
  partition 0 head in all-partitions mode (missing, malformed, or not verifying under check 1 or 2) ends the scan with exit 3 and is **never** a finding: a verdict does not depend on a resource limit. The one exception is the trailing-edge walk (check 5): exceeding its hop limit is a `listing-mismatch` finding, because a walk that cannot reach the window's end shows that the index and the chain have diverged.

### Finding kinds {#finding-kinds}

Every finding names a kind, a partition and, where it can, a root. All findings are equally serious: any one means the window is **not** verified clean.

| Kind | Raised by | Meaning | Counter-example bundle |
|------|-----------|---------|------------------------|
| `root-signature` | step 2 | A root has no signature, an invalid signature, a key id that matches no pinned key, or a payload that fails the envelope rules (unsupported `format_version` or `hash_alg`, a signed `key_id` that differs from the envelope's), or an anchored object that is not a serialized envelope. | no |
| `chain` | steps 1, 2 | A root's `prev_root_hash` does not match its predecessor, a predecessor is missing or deleted, roots are out of order, or the chain mixes hash algorithms. | no |
| `listing-mismatch` | steps 1, 2, 5 | An anchor listing or discovery index entry disagrees with the signed root it points at (wrong partition, wrong timestamp), an object under the partition's root prefix whose key is not a root key, or a walk back to the trailing edge exceeded its limit. | no |
| `anchor-proof` | step 3 | A root's anchor proof (immudb proofs, or S3 checksum, content, version or Object Lock) failed. | no |
| `contiguity` | step 4 | A root starts at or before its predecessor's last offset. | no |
| `anchor-head` | step 5 | The head is not a signed head envelope, has a missing, unpinned or invalid signature or fails the envelope rules, has an implausible `head_ts`, or disagrees with the signed root it names (including `root_hash`). | no |
| `stale-head` | step 5 | The head is authentic but `trusted_now - head_ts` exceeds `max_head_age`: a replayed (rolled-back) head, a stalled notary, or a decommissioned deployment. Exit 2. | no |
| `tail-truncation` | step 5 | Roots at the end of the window were withheld. | no |
| `missing-head` | step 5 | A partition that has roots has no head. | no |
| `partition-coverage` | step 6 | A partition expected by the signed `partition_count` has no roots, or the window was emptied. | no |
| `anchor-delete-marker` | step 3 (S3) | A delete marker hides a root object. | no |
| `batch-density` | step 7 | The leaves served for a root do not recompute to its anchored Merkle root. | yes (no record embedded) |
| `record-existence` | step 8 | A sealed record is absent but still inside its retention floor, its authorization could not be determined, or leaves sharing an id carry different hashes. | yes (names the record; no record data) |
| `record-content` | step 8 | A record's stored bytes do not hash to its anchored leaf hash. | yes (modified bytes embedded, else no record data) |
| `existence-response` | step 8 | The proxy sent an unrequested or duplicate row, a found row whose `leaf_hash_b64` differs from the anchor-verified leaf hash, or, under `--skip-content`, an oversized row: the proxy is misbehaving, not evidence that a record is missing. | no (it would assert an absence that is not real) |

**Notes** are informational lines that are never findings and never change the exit code, for example: a leading edge verified or a genesis root; a partition whose head lies
outside the window; each partition's head age; that head freshness was not checked (`--max-head-age 0`); a requested partition that has never anchored; WORM lock expired (see step 3); delete markers not checked; a record id sealed at several positions with identical content; and the scanned partitions versus the attested
`partition_count`.

### Counter-example bundles {#counter-examples}

A `batch-density`, `record-existence` or `record-content` finding pinpoints `(partition, offset, leaf_index, root_id)` (a `batch-density` finding is
pinned to the root, with no offset or leaf index), and the scan writes a portable `.mpeb` bundle of the first such finding that can be pinpointed (see the
[bundle schema](/reference/verification-bundle-schema#counter-example-bundles)). The offline verifier rejects it, by design: re-verifying it always exits 1, because the
bundle exists to show something that did not verify.

## Signed head {#signed-head}

Each partition has one **head**: the notary's attestation of the partition's current tip, anchored in a mutable location (S3 `heads/<partition>.pb`, immudb key
`partition-N-latest`). A signature over the tip alone would prove nothing, because every head the notary ever wrote would stay valid forever and an attacker could replay the
one signed when an older root was the tip. What bounds a rollback is a **signed timestamp that is refreshed**: an old head carries an old `head_ts`, and a fresh one needs the notary key.

### Signed head fields

A head is a `SignedHead` carried verbatim as the `payload` of an envelope whose `payload_type` is the head type, so a head cannot be replayed as a root and vice versa (the [PAE](#envelope) binds the type).

| Field | Meaning |
|-------|---------|
| `format_version`, `hash_alg`, `key_id` | As for a root: `format_version` MUST be 2, `hash_alg` supported, and `key_id` equal to the envelope's. |
| `partition` | The partition number. |
| `root_id`, `root_hash` | The tip root. The hash binds the head to that root's bytes. |
| `to_seq`, `notary_ts_to` | Copied from the tip root. For a partition whose tip is a [never-sealed heartbeat](#heartbeat-roots), `to_seq` is 2<sup>64</sup>−1, as on that root. |
| `head_ts` | Epoch milliseconds when the head was signed. It increases for a partition and is not below the tip root's `notary_ts_to`; check 2 below tolerates 5 minutes of difference. |

### Head refresh {#signed-head-obligations}

The notary signs a head after every sealed root (batch or heartbeat) and refreshes the head of an idle partition
periodically, at an interval the operator configures. The refresh is the liveness signal that roots do not provide: an idle
partition has one heartbeat root and then no more, so without a refresh its head would only get older. An auditor
therefore sets `max_head_age` above the refresh interval plus the lag they expect; see [Residual risks](#residual-risks).

### Verification {#signed-head-verification}

A verifier parses the head: the stored bytes MUST be a `SignedEnvelope` with the head `payload_type`, whose payload decodes to a `SignedHead` for the partition it was read for, with a non-empty `root_id` and `root_hash` and a positive `notary_ts_to` and `head_ts` (protobuf unknown fields are tolerated). Then, in order:

1. The envelope fails [rules 1 to 5](#verifier-rules) (unsigned, unpinned `key_id`, invalid signature, unsupported `hash_alg` or `format_version`, a relabelled `key_id`): an `anchor-head` finding. The head is treated as malformed and is not used for the tail.
2. `head_ts` is more than 5 minutes after `trusted_now`, or `head_ts < notary_ts_to - 5 minutes`: an `anchor-head` finding. `trusted_now` is the verifier's own clock, which the auditor can set (`--trusted-now`): a `trusted_now` earlier than the head therefore makes a live head future-dated, so a historical audit that sets it must expect this finding (or, when the partition count has to be read from partition 0's head, a configuration failure, exit 3) and supply the partition set explicitly.
3. Cross-check against the signed root the head names (it must exist, verify, and agree on `partition`, `to_seq`, `notary_ts_to`, `root_hash` and `hash_alg`): an `anchor-head` finding otherwise.
4. `trusted_now - head_ts > max_head_age`: a `stale-head` finding. The head is authentic, so it is still used for the tail check.

`max_head_age` defaults to 24 hours (matching the immudb [freshness bound](#immudb-freshness)), is at most 365 days, and applies to both anchor types. Only an explicit `0` disables the
check, and the report then notes that head freshness was not checked. An idle partition is confirmed only by a head that verifies; the head of partition 0 in all-partitions mode must verify
or the scan exits 3.

### What it bounds {#signed-head-bound}

A rollback of the head, and so a truncated tail, becomes **at most `max_head_age` of tail** rather than unlimited and silent. The residual risks are in [Residual risks](#residual-risks). No new trust root is
introduced: the head is signed by the notary key a verifier already pins.

## Conformance vectors {#conformance-vectors}

Two sets of known-answer vectors let an independent implementation be tested against both this document and a real notary.

- **Specification vectors, computed from this document** by code that restates the primitives with the standard library (so the primitive, envelope, ALH and HTree vectors test this document, not the reference implementation; the `bundle` cases are assembled with the repository's own Merkle and hashing helpers):
  [`pkg/audit/verify/testdata/spec-vectors/`](https://github.com/manetu/policyengine/tree/main/pkg/audit/verify/testdata/spec-vectors)
  holds `vectors.json` and a `README.md`. They cover the PAE, hashes under both algorithms, `key_id`, the positioned leaf, Merkle roots
  and inclusion proofs, `root_id`, envelope accept and reject cases for each [verifier rule](#verifier-rules), immudb ALH and HTree
  computations, and two duplicate-id vectors (identical leaf hashes: informational; different leaf hashes: anomaly). The README
  lists every section and how to read it.
- **Backend-produced vectors** (so they agree with the producer, not only with this document):
  [`pkg/audit/verify/testdata/backend-golden/`](https://github.com/manetu/policyengine/tree/main/pkg/audit/verify/testdata/backend-golden)
  holds primitive vectors generated by the real backend, and
  [`cmd/mpe/subcommands/audit/bundle/testdata/backend-golden/`](https://github.com/manetu/policyengine/tree/main/cmd/mpe/subcommands/audit/bundle/testdata/backend-golden)
  holds complete `.mpeb` bundles the backend produced, with the public keys needed to verify them and the expected verdict and exit code
  for each. Each directory's `README.md` describes its contents.

An implementation is conforming when it reproduces every primitive vector exactly, rejects every reject case, and gives the
expected verdict and exit code for every bundle.
