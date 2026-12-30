---
sidebar_position: 6
---

# mpe audit

Verify and inspect Manetu audit tamper-evidence: offline verification of a verification bundle
(`bundle verify`), a non-authoritative decoded view of a bundle (`bundle inspect`), or completeness,
online and anchor-authoritative (`completeness`).

`mpe audit` itself ships in the Community CLI at no cost. `bundle verify` and `bundle inspect` are
pure offline tools with no dependency on a live PolicyEngine deployment; `completeness` reads the
anchor and the notary's read-only proxy. The **artifacts** it verifies (verification bundles,
notarized batch roots, external anchors) are produced by the <FeatureChip variant="premium" />
audit-integrity (tamper-evident notary) feature described in [Audit & Access
Records](/concepts/audit). Without that feature enabled on the deployment that wrote a record,
there is nothing for `mpe audit` to check.

## Prerequisites

- A <FeatureChip variant="premium" /> deployment with audit integrity (the tamper-evident notary)
  enabled, so that records are sealed and anchored.
- For `audit bundle verify`: a verification bundle (a binary `.mpeb` file, a serialized protobuf) fetched from that deployment, plus the
  notary's public key obtained out-of-band (see [Where to Obtain Each Key](#where-to-obtain-each-key)).
- For `audit completeness`: network access to the deployment's notary proxy (`--notary-url`) and
  to the anchor backend, with credentials for both. The notary proxy needs the deployment's normal
  API authentication, supplied as an Authorization header value with `--notary-auth-header` (or
  its env/file forms, see [Passing secrets](#passing-secrets)); use `--notary-ca-cert` if the
  deployment's certificate is signed by a private CA. The anchor backend needs read access: S3
  credentials or the immudb username and password.

## Exit code meanings

Exit 3 means a configuration, input or infrastructure error for every subcommand. Exit 0 means
clean for `bundle verify` and `completeness`; for `bundle inspect` it only means the bundle
decoded, because `inspect` verifies nothing. Exit 1 is used by `bundle verify` for tamper evidence
or a failed check (`bundle verify` has no exit 2: a record is either verified by its inclusion proof
or it is not). `bundle verify` alone uses exit 4 for *cannot verify*: a signed root names a key you
have not pinned and nothing else is wrong, which is what a key rotation looks like (see
[Key Rotation](#key-rotation)). `completeness` uses exit 2 for *findings* (the scan found a discrepancy).

An unrecognized flag, or a flag with a missing or invalid value (for example `--require-chain=maybe`),
is a usage error and exits **3**, never 1, so a script can tell a typo from tampering. `mpe audit`
with no subcommand prints help and exits 3. So does a bad flag given before the subcommand (`mpe --bogus audit bundle verify`).

An internal error in the verifier (a crash) is reported on stderr and exits **3** as well, never 1 or 2, so a crash can't be read as a clean result or as a verification failure. Treat any other exit code (anything outside 0 to 3, or 4 from a command other than `bundle verify`) as a crash of the verifier.

See [Key terms](#key-terms) for the vocabulary used on this page. The rules these commands implement are specified in the [Audit Integrity Specification](/reference/audit-integrity-spec).

## Key terms

- **notary proxy**: the read-only HTTP endpoints of the deployment that `audit completeness` calls (`--notary-url`)
  for a root's leaf list and for stored records. It is untrusted: the verifier trusts it only to supply
  evidence, never to vouch for it.
- **notary**: the component that seals batches of access records into signed Merkle batch roots. Its
  public key, obtained out-of-band, is the trust root for `mpe audit`.
- **anchor / anchor tier**: an external store (immudb or S3-compatible object storage, one per deployment) that holds
  every batch root independently of the notary. The *tier* is which backend, and how strongly it
  protects the roots, so it appears in the report (`Anchor tier: ...`).
- **partition**: an independent, numbered sequence of batch roots. The notary signs the total
  `partition_count` into every root, so the scan can tell when a partition has been removed.
- **batch root**: a signed Merkle root over one batch of records, chained to its predecessor root by
  `prev_root_hash`.
- **leaf**: one record's entry in a batch's Merkle tree. Its `leaf_hash` is the digest (SHA-384 by default,
  SHA-256 supported; signed into each root) of the record's verbatim protobuf bytes, and the tree folds that
  hash into a positioned leaf (see the [specification](/reference/audit-integrity-spec)). A record has no signature of its own;
  it is proven by this hash and a Merkle inclusion proof under a signed root.
- **heartbeat root**: a root with no leaves (`tree_size == 0`) that the notary seals once a partition
  goes idle, so that a quiet partition is distinguishable from a deleted one.
- **notary_ts**: the notary's own timestamp for a root (`notary_ts_from` / `notary_ts_to`). Scan
  windows are expressed in it.
- **WORM / Object Lock**: write-once-read-many storage. On S3 the anchor objects carry a COMPLIANCE
  mode Object Lock retention, which prevents deletion or overwrite until the retain-until date.
- **ALH**: immudb's accumulated linear hash, `sha256(txID || prevALH || innerHash)`, which chains
  each immudb transaction to all earlier ones. Its value is what immudb's signed state commits to.
- **HTree**: immudb's per-transaction hash tree over that transaction's entries. An immudb inclusion
  proof for an anchored root runs through the HTree up to the ALH.

## Synopsis

```bash
mpe audit bundle verify --public-key <key.pem> [--public-key <old-key.pem> ...] [options] [<bundle.mpeb> | -]
mpe audit bundle inspect [--json] [<bundle.mpeb> | -]
mpe audit completeness (--last <span> | --from-ts <time> [--to-ts <time>]) \
  --notary-public-key <key.pem> --anchor-type <s3|immudb> [anchor options] \
  --notary-url <url> [--partitions <spec>] [options]
```

## Subcommands

| Subcommand | Description |
|------------|-------------|
| `bundle verify` | Offline-verify a single-record or set bundle against out-of-band trust roots |
| `bundle inspect` | Decode a bundle, its AccessRecords and its root/head payloads for reading. **Non-authoritative: verifies nothing** |
| `completeness` | Run the online, anchor-authoritative completeness scan across a notary_ts window |

The bundle is a positional argument (`mpe audit bundle verify -k key.pem bundle.mpeb`) or the
`--bundle` (`-b`) flag (`mpe audit bundle verify -k key.pem --bundle bundle.mpeb`); give it once, not
both. Omit it or pass `-` to read standard input.

`bundle verify` and `completeness` check different halves of the same tamper-evidence story.
`bundle verify` proves that a given record, once you already have it, has not been modified.
`completeness` proves that nothing was silently deleted — a static, offline artifact cannot prove
that negative, so completeness is necessarily an online check against a live deployment's anchor
and notary state. `bundle inspect` is for reading: use it to see what a bundle claims, then
`bundle verify` to establish whether the claims hold. See the
[Verification Bundle Schema](/reference/verification-bundle-schema) reference for the algorithm
`bundle verify` implements.

## audit bundle verify

Offline-verify a Manetu audit verification bundle against out-of-band trust roots.

### Description

`audit bundle verify` is a standalone, offline verifier for **audit verification bundles** produced by a
Manetu PolicyEngine deployment with the audit-integrity (tamper-evident notary) feature enabled. It
independently re-derives and checks a bundle's cryptographic evidence — Merkle inclusion proof, signed batch root, and the external anchor (immudb or S3-compatible object storage — a
deployment configures exactly one) — without contacting a live service.

`audit bundle verify` trusts **only** the out-of-band public key(s) supplied on the command line. It
never reads a trust root from the bundle itself or from a live endpoint — a bundle or a live
service is exactly what an adversary controls under the notary's threat model, so trusting a key
from either would let an adversary supply their own key alongside a forged proof.

### Options

| Option | Alias | Description | Required |
|--------|-------|-------------|----------|
| `--public-key` | `-k` | Path to a PEM file of notary signing public keys, or `-` to read it from standard input. The file may hold one key or a whole **keyring** (several concatenated PEM blocks); **repeat** the flag to pin more files. Pin every key the notary has used (e.g. the retired and the current key across a rotation) — see [Key Rotation](#key-rotation) | Yes |
| `--bundle` | `-b` | Path to the binary `.mpeb` bundle, as an alternative to the positional argument (the same bundle given both ways is exit `3`). `-` reads standard input; an empty value is exit `3` | No |
| `--immudb-public-key` |  | Path to PEM-encoded immudb server public key (out-of-band trust root for immudb anchor validation) | No |
| `--require-anchor` | `-a` | The anchor type (`immudb` or `s3`) that must be present and verifiable; that anchor entirely absent from the bundle, or (immudb only) present without its corresponding public-key flag, fails closed. A root is anchored to exactly one backend, so requiring both types together is rejected outright (exit 3). A required **s3** anchor is checked offline only, so it can be consistent with the bundle but never shown to exist: it is exit 1 unless `--accept-s3-consistency-only` is also given. | No |
| `--accept-s3-consistency-only` | `-s` | Let a required s3 anchor (`--require-anchor s3`, or `--expect-s3-bucket`, which implies it) pass on consistency alone. The offline check only compares the anchor's `content_digest` with the digest of the bundle's own signed root and never contacts S3, so whoever builds a bundle can attach a consistent anchor to an object that was never written. Without this flag such an anchor is `s3 anchor: FAILED` (exit 1), with the reason and the `aws s3api head-object` command that confirms the object exists. It does not rescue an absent anchor or one that does not bind to the root. | No |
| `--require-chain` | `-c` | Fail (exit 1) when the bundled roots of a partition are not one contiguous chain: a hole between two bundled roots, or a root that no bundled root links to. A bundle that only starts partway through the history stays a `Chain continuity: CAVEAT`, so this does **not** prove the bundle reaches genesis (use [`mpe audit completeness`](#audit-completeness)). See [Strict Chain Checking](#strict-chain-checking) | No |
| `--expect-immudb-database` | | Fail (exit 1) unless the immudb anchor is for this database. The immudb signing key identifies a server, not a database, so without this an anchor for another database on the same server also verifies. Requires `--immudb-public-key` (exit 3 without it, since the anchor would otherwise not be checked and the pin never compared) and implies `--require-anchor immudb`, so a bundle with the anchor stripped fails; it cannot be combined with `--require-anchor s3` (exit 3) | No |
| `--expect-s3-bucket` | | Fail (exit 1) unless the s3 anchor names this bucket. The signed root does not name a bucket, so without this the anchor's bucket is whatever the bundle says (the output then reports `bucket not pinned`). Implies `--require-anchor s3`, so a bundle with the anchor stripped fails; it cannot be combined with `--require-anchor immudb` or `--expect-immudb-database` (exit 3). Because it implies a required s3 anchor, it also needs `--accept-s3-consistency-only`. | No |
| `--max-anchor-delay` | | Longest an immudb anchor may have been written after its root was sealed (the root's signed `notary_ts_to`): a span such as `24h` or `7d`, at most `365d` (default: `24h`), or `0` for no limit. A transaction that predates its root by more than 5 minutes, or was written later than this, fails (exit 1). The notary may anchor a root late after an anchor outage, so raise it to cover a real outage or a delayed or re-run anchoring. A longer limit lets a holder of the notary signing key backdate a root by that much. Requires `--immudb-public-key` (exit 3 without it) | No |
| `--expect-record-id` | | The record id you asked for. Exit 1 unless a verified record itself embeds this `metadata.id`; without it, a bundle for a different genuine record also verifies. For a single-record bundle that record must be the one asked for. A set bundle must contain a verified record with this id (other records may accompany it) and otherwise prints `Expected record: FAIL`. A record that did not verify cannot satisfy it. A bundle with no `record_id` is `TAMPERED` regardless | No |
| `--trusted-now` |  | The verifier's "now", same formats as `--from-ts` (default: current time). It decides each root's retention floor: an absence is authorized only once the root's `notary_ts_to` plus its retention period is before this instant. Take it from the verifier's own clock, never from the audited system. It is taken as given: unlike `audit completeness`, `audit bundle verify` does not refuse a time ahead of the machine's clock, and a later "now" excuses more deleted records. | No |

The bundle (file or stdin) is capped at 256 MiB and every PEM key file at 1 MiB; an oversized input is
rejected rather than silently truncated.

### Examples

#### Verify a Bundle File

```bash
mpe audit bundle verify --public-key notary-public-key.pem bundle.mpeb
```

#### Verify From Stdin

```bash
cat bundle.mpeb | mpe audit bundle verify --public-key notary-public-key.pem
```

#### Verify With an immudb Anchor, Fail Closed if Absent

```bash
mpe audit bundle verify \
  --public-key notary-public-key.pem \
  --immudb-public-key immudb-public-key.pem \
  --require-anchor immudb \
  bundle.mpeb
```

#### Verify With an S3 Anchor Required

S3's `content_digest` binding needs no out-of-band key — it is a pure function of the bundle's own
signed-root envelope — so `--require-anchor s3` never takes a corresponding public-key flag. For the
same reason the offline check cannot show that the object exists: whoever builds a bundle can attach a
consistent anchor to an object that was never written. A required s3 anchor that is only consistent is
therefore exit 1 unless you pass `--accept-s3-consistency-only`, which says you will confirm existence
yourself with the `aws s3api head-object` command the output prints:

```bash
mpe audit bundle verify \
  --public-key notary-public-key.pem \
  --require-anchor s3 \
  --accept-s3-consistency-only \
  bundle.mpeb
```

#### Key Rotation

`--public-key` may be given more than once to pin a **keyring** (a path containing a comma cannot be given here: the flag splits its value on commas, so repeat the flag instead). A single file may also hold several concatenated PEM blocks, which is how the notary publishes its current and retired keys together, and `-k -` reads such a keyring from standard input. A damaged or truncated block is a key-load error (exit 3), never a shorter keyring. The verifier computes each pinned
key's id itself — the first 16 hex characters of the SHA-384 of its DER-encoded SubjectPublicKeyInfo,
the same derivation the notary uses — and verifies every signed root (including an embedded predecessor
root) with the pinned key whose id matches the envelope's `key_id`. A root is never checked against
whichever key happened to be supplied. A root whose key id is missing is malformed and **fails closed**
(exit 1). A root that names a key id matching no pinned key is **cannot verify**, not tampering: after a
rotation the retired key's roots look exactly like this until the retired key is pinned too. When that
is the only thing wrong, the command exits **4** and prints

```text
Root signature: CANNOT VERIFY (key-id mismatch, possible key rotation)
  key-id mismatch: cannot verify root <root_id>, signed by key <key_id>, which is not in your pinned keyring (pinned: <ids>). This may be a normal key rotation: ...
  Key ids this bundle needs: <key_id>
```

listing every key id the bundle needs. Fetch the notary's whole keyring and pin it, then run again; if no
rotation is known to have happened, treat exit 4 as a possible forgery and investigate. Exit 4 never means
verified: any other failure, including a forged signature under a *pinned* key, a tampered record or a
failed anchor, still exits 1, whether or not an unpinned key is also present. A record under a root you
could not check is reported `CANNOT VERIFY`, never `TAMPERED`, and `--require-chain` does not turn an
unpinned predecessor root into a failure.

`key_id` is a selector, never evidence: it is also signed inside the root payload, and the payload's
`key_id` must equal the envelope's. `Signature.alg` in the bundle is informational: the algorithm is
always derived from the pinned key's type, and an `alg` that disagrees with the key type is rejected.

```bash
mpe audit bundle verify -k notary-2025.pem -k notary-2026.pem bundle.mpeb
```

#### Strict Chain Checking

By default a root whose predecessor is not embedded in the bundle yields `Chain continuity: CAVEAT`
and still exits `0`: a stripped `prev_signed_root` is indistinguishable from a legitimately minimal
bundle, and a set bundle always carries this caveat for any root whose predecessor was not selected
into it. Scripts that gate only on the exit code should pass `--require-chain` (`-c`), which requires
the bundled roots of each partition to form one contiguous chain.

A bundle is a window onto a longer history, so the chain may be open at its old end: strict mode accepts
the one root of a partition whose predecessor is absent when a bundled root links to it, and reports it
as the usual `CAVEAT` (exit `0`). A single-record bundle from the service has this shape for any record
that is not in the partition's first root, so it passes strict mode. Strict mode fails (exit `1`) when:

- there is a hole between two bundled roots: a partition has more than one root with no predecessor in
  the bundle (a genesis root counts, so a genesis root plus a root whose predecessor is missing is a hole); or
- a root's predecessor is missing and no bundled root links to it, so nothing ties it to the rest.

A root whose predecessor is signed by a key you did not pin is not counted, and the second check is not
applied while any root is unpinned: that outcome is exit `4`, not a failure.

`Chain continuity: OK` means at least one link was actually compared. A bundle in which no link could
be checked (it holds no signed root, or every root claims to be the first, with no `prev_root_id`)
reports `Chain continuity: CAVEAT — no chain link was checked`: a root's claim to be the first is not
evidence of continuity with earlier roots. That caveat is informational, and `--require-chain` does not
turn it into a failure (it only elevates a predecessor that is named but missing).

:::warning
`--require-chain` does **not** prove the bundle holds the complete history. Earlier releases required every
root's predecessor to be embedded, so a pass meant the bundle reached genesis. It no longer does: a bundle
with its older history cut off passes as long as the roots that remain are contiguous. Do not use `-c` as a
"this is the complete history" gate. To prove a bundle reaches genesis, use
[`mpe audit completeness`](#audit-completeness).
:::

```bash
mpe audit bundle verify --public-key notary-public-key.pem --require-chain bundle.mpeb
```

### Where to Obtain Each Key

| Key | Source |
|-----|--------|
| `--public-key` | The notary's ML-DSA-87 public key (ECDSA and Ed25519 notary keys are not accepted), published by the deployment (e.g. `GET /api/v1/notary/public-key`) or distributed by the operator out-of-band. |
| `--immudb-public-key` | The immudb server operator's signing key — obtain from the server operator, never from a bundle or a live immudb connection. |

Fetch each key once, store it alongside the others (e.g. in a customer audit repository), and
reuse that pinned copy for every future verification — re-fetching per verification reintroduces
the live-server trust this command is designed to avoid.

### Exit Codes

| Code | Description |
|------|-------------|
| 0 | All bundled records `VERIFIED` (this never means the bundle is *complete* — see [Output](#output)) |
| 1 | Tamper evidence or a failed check. Any of:<br/>• tampering detected (a recomputed leaf hash, Merkle inclusion proof or signed root does not match)<br/>• an anchor's proof was invalid (when its public-key flag was supplied), or an immudb anchor was written more than `--max-anchor-delay` after its root was sealed, or before it<br/>• a `--require-anchor` type was absent from the bundle or present without its public-key flag<br/>• the root hash-chain link failed to verify, or two roots name the same predecessor (a fork), or `--require-chain` was given and a root's predecessor is not embedded<br/>• the retention policy of any root could not be evaluated (an unspecified mode or an unparsable duration)<br/>• an envelope signature's `alg` disagrees with the pinned key type, or a signature names no `key_id` (a root that names a key you have not pinned is exit 4, unless something else also failed)<br/>• an unknown `format_version`, an `*_UNSPECIFIED` value, or `hash_alg` mixed within the bundle<br/>• a root's `root_id` is not the id recomputed from that root's signed fields, or differs from the `root_id` signed into it, or the root chain ordering rules were violated<br/>• the same record id appears with different leaf hashes (the same id and leaf hash is reported as informational), or the declared `requested_ids` do not match the bundled records |
| 3 | Bundle parse error, key load error, invalid flag value, an internal error in the verifier, or the report could not be written to standard output (for example a full disk), which turns a would-be exit 0 into exit 3 |
| 4 | **Cannot verify: unknown signing key.** A signed root names a `key_id` that is not in your pinned keyring and **nothing else failed** (usually a key rotation; see [Key Rotation](#key-rotation)). Pin the retired keys as well and run again; if no rotation is known, treat it as a possible forgery. Any other failure still exits 1 |

### Output

`audit bundle verify` prints a human-readable line per record, the batch root's signature and
chain-continuity status, any anchor verification results, an overall result-set summary, and a
`RESULT:` verdict line that always mirrors the process exit code — the single line to parse or
diff in a script, so a component line further up (e.g. `All 1 bundled record verified`) can never look
contradictory next to a non-zero exit. `RESULT:` is the verdict line, not necessarily the *last*
line of output, though: when any anchor is present, an `Anchor verification commands:` block (an
`aws s3api head-object` command for the S3 object and the immudb database/transaction reference, for independent cross-checking) is printed
immediately after it. A script that keys off the exit code should match the `RESULT:` line
itself, not assume it is the final line (`tail -1`).

```
Root tN5Se7EozzvCUlTkCima9wNCUKy9Vv7KtL_POXFWDhNNjVUcvtQAUOkQomhycKtX: VERIFIED (key_id 17f07bd69b4674ac, hash SHA_384, partition 3, seq 100-100, 1 leaf)
Record golden-rec-1: VERIFIED (leaf hash and merkle inclusion under the signed root verified; leaf=9398530a7b2e73dc…, merkle=OK, root=b3a92f464f07…)
Root signature: OK
Hash algorithm: SHA_384
Chain continuity: CAVEAT — no chain link was checked: every root claims genesis (no prev_root_id), so continuity with earlier roots is not shown
immudb anchor: SKIPPED — 0 verified, 0 failed, 1 skipped across 1 root(s)
s3 anchor: SKIPPED — 0 verified, 0 failed, 1 skipped across 1 root(s)
Requested ids: OK — all 1 declared requested_ids present (declaration is unsigned)
All 1 bundled record verified
Note: a bundle does not prove completeness — it cannot show that no records were omitted. Use `mpe audit completeness` against the anchor for that.
Anchoring: NOT ANCHORED — the signed roots check out against the pinned key, but no independent immudb anchor was verified (for an immudb anchor pass --immudb-public-key and --require-anchor immudb; for an S3 anchor run `mpe audit completeness`). Whoever holds the notary signing key could have produced a self-consistent bundle.
RESULT: OK (exit 0)
```

`All N bundled records verified` means only that **every record in this bundle verified**: it
is a per-bundle roll-up of the checks above, not a completeness claim in the `audit completeness`
sense below, and the `Note:` line beneath it says so on every run. Nor does it show that every
authorization decision produced a record: see [What the evidence proves](/reference/audit-integrity-spec#what-the-evidence-proves). A record's
`record_id` is bound to the `metadata.id` inside its verbatim `record_pb` (a mismatch is `TAMPERED`). A record
with no `record_pb`, a leaf hash that does not match `record_pb`, or an inclusion proof that does not reach its
signed root is `TAMPERED`: there is no per-record signature and no "not sealed" state, so a record either
verifies against a signed root or it does not.

When `audit bundle verify` exits 0 without a verified immudb anchor it prints an `Anchoring: NOT ANCHORED`
line before `RESULT:`: the signatures check out against the pinned key, but nothing independent ties
the root to an anchor, so whoever holds the notary signing key could have produced a self-consistent
bundle. For an immudb anchor, pass `--immudb-public-key` and `--require-anchor immudb` to close that gap; for an S3 anchor, run `mpe audit completeness`.

:::warning
Exit code `0` does not mean the bundle is anchored. A script that checks only the exit code will treat an
unanchored bundle as verified. Either pass `--require-anchor immudb` (with `--immudb-public-key`) so a missing anchor
fails, or also check for the `Anchoring: NOT ANCHORED` line.
:::

#### Output Lines

The happy-path example above is not the only shape of output. The complete set of lines `audit
bundle verify` can print, and whether each one affects the exit code:

| Line | Meaning | Affects exit code? |
|------|---------|---------------------|
| `Root <id>: VERIFIED (key_id ..., hash ..., partition ..., seq a-b, N leaves)` | A signed root's envelope verified under a pinned key, its id was recomputed correctly, and its digest lengths match its `hash_alg` | — |
| `Root <id>: FAILED — <detail>` | A signed root envelope was rejected (`bad-signature`, `alg-mismatch`, `key-id-mismatch`, `unknown-format-version`, a signature with no `key_id`, ...; see the [spec](/reference/audit-integrity-spec#verifier-rules)) | Yes — forces exit 1 |
| `Root <id>: CANNOT VERIFY — signed by key_id <key_id>, which is not in the pinned keyring` | The root's signature names a key you have not pinned (see [Key Rotation](#key-rotation)) | Exit 4 if nothing else failed; exit 1 if anything else did |
| `Record <id>: CANNOT VERIFY (...)` | The record sits under a root signed by an unpinned key, so its inclusion could not be checked. It is not evidence of tampering | Exit 4 if nothing else failed |
| `Record <id>: VERIFIED (...)` | Leaf hash recomputed from `record_pb`, `record_id` bound to the embedded `metadata.id`, and Merkle inclusion under the signed root all passed | Contributes to the overall verdict |
| `Record <id>: TAMPERED (...)` | Leaf hash, id binding, root lookup, `hash_alg` agreement or Merkle inclusion failed | Yes — forces exit 1 |
| `Root signature: OK` | Every signed root verified | — |
| `Root signature: TAMPERED (a signed root failed verification)` | A signed root failed (see the `Root ... FAILED` lines) or its id was wrong | Yes — forces exit 1 |
| `Root signature: CANNOT VERIFY (key-id mismatch, possible key rotation)` | A signed root names a key you have not pinned and no root failed for any other reason. The `key-id mismatch:` lines that follow name each root and key id, list **every key id the bundle needs**, and say what to do | Exit 4 if nothing else failed |
| `Root signature: MISSING (...)` | The bundle carries no `signed_roots` at all, so the records have nothing to be verified against | Yes — forces exit 1 |
| `Root id: FAIL — ...` | A root is filed under an id that its signed fields do not produce, or the id cannot be recomputed | Yes — forces exit 1 |
| `Hash algorithm: <alg>` / `Hash algorithm: FAIL — ...` | The algorithm in use / `hash_alg` is mixed within the bundle (spec rule 6) | `FAIL` forces exit 1 |
| `Chain continuity: OK — chain links verified` | At least one link was compared, and every predecessor present in the bundle linked: hash, partition, `notary_ts_to` and offset ordering | — |
| `Chain continuity: CAVEAT — <detail>` | A root's `prev_root_id` names a root that is not among the bundle's `signed_roots` (walking the full chain is done by `audit completeness`); or no link was checked at all, because the bundle holds no signed root or every root claims to be the first | No — non-fatal; `--require-chain` elevates it only when the bundled roots are not one contiguous chain (a hole, or a root nothing links to) |
| `Chain continuity: FAIL — <detail>` | A predecessor that **is** in the bundle did not link (hash mismatch or ordering violated), or two roots name the same predecessor (a fork); or the roots of one partition overlap in their offset ranges or include a second root with no predecessor; or `--require-chain` was given and the bundled roots are not one contiguous chain (a hole between two bundled roots, or a root that nothing links to) | Yes — forces exit 1 |
| `Note: record id <id> appears at N positions with identical content ...` | The same record id at several positions with the same leaf hash: a benign producer retry, counted once (spec rule 7) | **No** — informational only |
| `Record <id>: TAMPERED — (partition P, offset O) is sealed into N different roots ...` | One position appears under more than one signed root, so the roots disagree about it (a forked chain), even if the record content is identical | Yes — forces exit 1 |
| `Duplicate records: FAIL — ...` | The same record id at several positions with **different** leaf hashes (relabelling or substitution); every position is reported | Yes — forces exit 1 |
| `Requested ids: OK / MISMATCH / DUPLICATED — ...` | `requested_ids` (an **unsigned** declaration) matches / does not match the bundled records / repeats an id | `MISMATCH` and `DUPLICATED` force exit 1 |
| `Expected record: FAIL — ...` | `--expect-record-id` was given and no verified record embeds that id | Yes — forces exit 1 |
| `Retention floor: WARNING — a root's notary_ts_to is below the authorized retention floor` | A root's `notary_ts_to` is older than the authorized retention floor | **No** — advisory only; exit code is unaffected |
| `Retention floor: ERROR — the retention policy could not be evaluated` | The root's `retention` mode is `MODE_UNSPECIFIED` or unknown, or its duration does not parse (only an absent policy means `RETAIN_ALL`) | Yes — forces exit 1 |
| `immudb anchor: VERIFIED / FAILED / PARTIAL / SKIPPED — <detail>` | See the immudb behavior table under [Step 7](/reference/verification-bundle-schema#step-7-optional-immudb-anchor-verification-fail-closed) | `FAILED` forces exit 1; `SKIPPED` and `PARTIAL` do not, unless `--require-anchor` names that type |
| `s3 anchor: CONSISTENT (bundle binding only, S3 not contacted) / FAILED / PARTIAL / SKIPPED — <detail>` | `CONSISTENT` means only that `content_digest` matches the bundle's own signed-root envelope, that `key` is the one the signed root implies, that `version_id` is present, and that `bucket` matches `--expect-s3-bucket` when given; S3 is never contacted and anyone can attach an `S3Anchor` to a genuine root, so `--require-anchor s3` does not prove the object exists, and a required s3 anchor that is only `CONSISTENT` is `FAILED` ("only consistency-checked") unless `--accept-s3-consistency-only` is given. See [Step 8](/reference/verification-bundle-schema#step-8-optional-s3--worm-anchor-content-binding-fail-closed) | `FAILED` forces exit 1; `SKIPPED` and `PARTIAL` do not, unless `--require-anchor` names that type |
| `All N bundled records verified` / `Bundle NOT fully verified: k of N ...` / `Bundle contains no records — nothing verified` | Roll-up of the per-record results; never a completeness claim | Mirrors, but does not itself set, the exit code |
| `Note: a bundle does not prove completeness ...` | Always printed; points at `audit completeness` | — |
| `Anchoring: NOT ANCHORED — ...` | Printed before `RESULT:` on a clean run with no verified immudb anchor | — |
| `RESULT: OK (exit 0)` / `RESULT: CANNOT VERIFY (exit 4)` / `RESULT: FAILED (exit N)` | The single verdict line to parse in scripts | Always equals the process exit code |
| `Anchor verification commands: ...` | Independent cross-check commands, printed **after** `RESULT:` | — |

For a set bundle the anchor line summarizes one tier across every root and has five states, so a
partly verified set never reads as fully verified: `VERIFIED` when every root's anchor verified,
`CONSISTENT` when every root's s3 anchor is self-consistent with the bundle (s3 only; S3 is not
contacted), `FAILED` when any failed, `PARTIAL` when some verified or were consistent and the rest
were skipped, and `SKIPPED` otherwise (including a set with zero roots). Anchor checks are driven by the roots in
`signed_roots`, not by which entries `anchor_refs` happens to carry, so stripping anchor
references from a root cannot be used to bypass `--require-anchor`. A bundle with a single root prints the
same line for it.

Every string that originates in the bundle is made safe before it reaches the terminal: control
characters (including terminal escape sequences) are rendered as visible `\xNN` / `\uNNNN`
escapes rather than silently dropped, so an operator can see that something was neutralized. The
printed `Anchor verification commands:` single-quote and escape every interpolated field, so each
command is inert when pasted into a shell as well as safe to display. Set bundles print one command
per root, in sorted root-id order, so identical input always produces identical output.

For a set (multi-record) bundle, offline verification confirms that what the bundle contains is
internally consistent — per-record integrity, Merkle inclusion, root signatures, and chain
continuity across `signed_roots` — and says nothing about records outside it; only
`audit completeness` can.

## audit bundle inspect

Decode a verification bundle for reading, **without verifying it**.

### Description

`audit bundle inspect` decodes a `.mpeb` bundle, every embedded AccessRecord (`record_pb`), and the
payload of every embedded signed root or head, into readable output. It checks no signature, Merkle
proof or anchor, so a tampered bundle decodes exactly as readily as a genuine one. Everything it
prints is therefore labelled **non-authoritative**, in a banner at the top and bottom of the text
output and in an `"authoritative": false` field plus a `notice` in `--json` output. To establish
trust, use [`audit bundle verify`](#audit-bundle-verify).

### Options

| Option | Alias | Description | Required |
|--------|-------|-------------|----------|
| `--json` |  | Emit one JSON document instead of the text summary. Protobuf `bytes` fields are base64, as protobuf JSON defines them; each record also carries `leaf_hash_hex` | No |

The bundle is the single positional argument; omit it or pass `-` to read standard input. A bundle
whose `record_pb` or envelope does not decode is still listed, with a decode error in place of the
decoded content.

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | The bundle decoded. This says nothing about whether it is genuine |
| 3 | The bundle could not be read or parsed, or a flag value is invalid (including an unrecognized flag) |

### Examples

```bash
mpe audit bundle inspect bundle.mpeb
mpe audit bundle inspect --json bundle.mpeb | jq '.records[].access_record'
```

## audit completeness

Run the online, anchor-authoritative completeness scan across a notary_ts window.

### Description

`audit completeness` proves the negative `audit bundle verify` cannot: that nothing was silently
deleted from a notary_ts window. It dials the anchor backend directly (S3 or immudb — whichever
tier the deployment is configured with) and calls the deployment's read-only NDJSON
notary proxy (`/api/v1/notary/leaves`, `/api/v1/notary/record-existence`) only for the
steps that need the record store. Everything needed to verify a root itself, including the notary's
signature and key id, comes from the anchor. Every field it reads is self-authenticating — hash- or
signature-checked downstream — so a compromised notary proxy can only omit evidence, never
forge it; omission is exactly what this scan is built to catch. A compromised service can also send
oversized responses to exhaust the scanner's memory, so each response is size-capped from a
`--max-memory` budget; exceeding a cap ends the scan with an error (exit 3), never a false clean
result and never a finding.

Per partition (every partition unless `--partitions` narrows it), for the given `[from-ts, to-ts)`
window, the scan runs the eight steps below. The full, normative algorithm, with the data formats it reads and
the exact conditions for each finding, is in the [Audit Integrity Specification](/reference/audit-integrity-spec#completeness-algorithm);
this is a summary.

1. **Enumerate** every anchored root directly from the anchor backend. On immudb the SQL discovery index is never trusted:
   roots it omits are recovered by walking `prev_root_id`, and every recovered root goes through steps 2 and 3.
2. **Verify each root's signature and its chain link** to its predecessor, using the signed envelope the anchor
   stores and the out-of-band `--notary-public-key` (repeat the flag to pin a keyring). The predecessor of the window's *first* root is
   checked too, on both anchor backends (the leading edge), so roots deleted at the start of a window are caught.
3. **Verify each root's own anchor proof** at the anchor's native depth: immudb's four checks and its freshness bound (`--max-anchor-delay`), or, on S3, the version-pinned
   object's checksum, content and Object Lock. An Object Lock that has expired *after* the root's retention floor passed is
   an informational note, not a finding (`WORM expired; provider-unprotected`).
4. **Verify offset ordering.** Overlap or regression is a `contiguity` finding. A forward jump is not: offsets with no leaf are
   normal, and are counted as `Non-leaf offsets (informational)`.
5. **Verify the head and the tail.** Check the partition's signed head (signature under a pinned key, plausible `head_ts`, agreement with the root it names, including its `hash_alg`) and its freshness against `--max-head-age`:
   an unusable or non-verifying head is `anchor-head`, and an authentic head older than the bound is `stale-head`. Every authentic head is also cross-checked against the signed root it names, whether or not it falls in the window; only the tail comparison depends on the window (the head's `notary_ts_to` must fall inside it). Whenever a root is listed at or after the
   window's end, also run the *trailing-edge check* (walking signed links back from that first root), whatever the head says. Withheld
   tail roots are `tail-truncation`. A head older than the listed roots, or a last root newer than the head, is never a finding.
6. **Verify partition coverage**, from the `partition_count` the notary signed into its roots.
7. **Verify batch density**: recompute each non-heartbeat batch's Merkle root from its leaf list and require equality with the
   anchored root hash.
8. **Verify record existence and content** for every leaf, retention-floor-aware. The scan decides whether an absence is
   authorized (from the root's anchored `notary_ts_to` and `retention` and `--trusted-now`); the proxy's own
   `authorized_absent` answer is ignored. With content verification on (the default) it also gunzips each record's stored bytes
   and hashes them itself; `--skip-content` turns this off and the result is labelled existence-only.

On the S3 tier the scan also lists object versions and raises `anchor-delete-marker` for any delete marker on a root object. If the
credentials may not call `ListObjectVersions` (`s3:ListBucketVersions`) the scan carries on and prints a note that delete markers
were not checked; that note is not a finding and does not change the exit code, so grant the permission, or review the notes, when
you rely on this check.

A discrepancy at step 7 or 8 pinpoints the exact `(partition, offset, leaf_index, root_id)` (a `batch-density` finding is pinned to
its root only) and is written to a portable **counter-example bundle**: an offline `.mpeb` bundle, independently
re-verifiable via `mpe audit bundle verify`.

The finding kinds, and what raises each, are tabulated in [Finding kinds](/reference/audit-integrity-spec#finding-kinds).

**Findings versus errors.** A finding means the evidence contradicts the claim of integrity and always exits 2. Resource limits
and unusable infrastructure are *errors* (exit 3), never findings: an oversized response, an unreadable head, or, on immudb
enumeration, a chain walk that exceeds its step limit or finds a cycle. The immudb chain-walk step limit is derived from `--max-memory` divided by the partition concurrency (about 100 bytes per step, never above 1,000,000), and the error names both settings. (During the trailing-edge walk, exceeding the step limit is a
`listing-mismatch` finding instead, because the walk follows signed links that an attacker cannot make loop without the notary key; a cycle there would break the strict `notary_ts_to` order and is a `chain` finding. That walk is limited to 100 hops on S3, where each hop lists the whole partition prefix, and to 1,000 on immudb, where a hop is one verified read; a healthy scan needs at most one.)

### Options

#### Window and Trust Root

| Option | Alias | Description | Required |
|--------|-------|-------------|----------|
| `--partitions` |  | Comma-separated partition indices and/or inclusive ranges to scan, e.g. `0,2,4-6` (a directed inquiry). **Default: every partition**, resolved from the `partition_count` the notary signed into its roots — see [Partitions](#partitions) | No |
| `--from-ts` | | Inclusive start of the notary_ts scan window. Accepts RFC 3339 with a zone (`2026-12-01T09:00:00-05:00`), a date (`2026-12-01`, meaning 00:00:00 UTC), `now`, or epoch milliseconds. Required unless `--last` is given | See `--last` |
| `--to-ts` | | Exclusive end of the window, same formats as `--from-ts` (default: now) | No |
| `--last` | | Scan this span ending at the window end (`--to-ts`, default now) instead of giving `--from-ts`: `90m`, `24h`, `7d`, `2w`. Mutually exclusive with `--from-ts` | See `--from-ts` |
| `--notary-public-key` | `-k` | Path to PEM-encoded notary signing public key. Repeatable: pins a keyring, selected by each anchored root envelope's `key_id` | Yes |
| `--trusted-now` |  | The verifier's "now", same formats as `--from-ts` (default: current time). It decides each root's retention floor (an absent record is authorized only once its root's `notary_ts_to` plus the retention period lies before this instant), the comparison with an S3 object's Object Lock retain-until date, and the age of the signed anchor head (see `--max-head-age`). It must come from the verifier's own clock, never from the audited system. A time more than 5 minutes ahead of this machine's clock is refused (exit 3) unless `--allow-future-trusted-now` is given, because a later "now" excuses deleted records: retention floors pass and S3 object locks look expired. An earlier time is not simply stricter: a head signed more than 5 minutes after it is future-dated, so an all-partitions scan cannot determine the partition count and exits 3 (pass `--partitions`), while with `--partitions` each such partition reports `anchor-head`. A far-future time makes every head older than `--max-head-age` and reported as `stale-head`, so also pass `--max-head-age 0`. `mpe audit bundle verify` does not read the head and is unaffected. | No |
| `--allow-future-trusted-now` | | Accept a `--trusted-now` more than 5 minutes ahead of this machine's clock, for a host whose clock is known to be behind. A warning states how far ahead it is. Absences up to that time are excused, so use it only with a time you have verified | No |

#### Anchor Backend

`--anchor-type=s3` rejects `--immudb-*` flags and `--anchor-type=immudb` rejects `--s3-*` flags, so a
mixed-up invocation cannot silently scan a different target than intended.

| Option | Alias | Description | Required |
|--------|-------|-------------|----------|
| `--anchor-type` | | Anchor backend to scan directly: `s3` or `immudb` | Yes |
| `--s3-bucket` | | S3 bucket the anchor store writes to | When `--anchor-type=s3` |
| `--s3-region` | | S3 region | When `--s3-endpoint` is not set |
| `--s3-endpoint` | | S3-compatible endpoint override (e.g. MinIO); empty selects the standard AWS endpoint | No |
| `--s3-access-key-id` | | S3 access key ID | When `--anchor-type=s3` |
| `--s3-secret-access-key` | | S3 secret access key. Prefer `$MPE_S3_SECRET_ACCESS_KEY` (see [Passing secrets](#passing-secrets)) | When `--anchor-type=s3` (or via env/file) |
| `--s3-secret-access-key-file` | | Read the S3 secret access key from a file (trailing newline trimmed) | No |
| `--s3-session-token` | | Optional S3 session token for temporary (STS, SSO, assume-role) credentials. Prefer `$MPE_S3_SESSION_TOKEN` (see [Passing secrets](#passing-secrets)) | No |
| `--s3-session-token-file` | | Read the S3 session token from a file (trailing newline trimmed) | No |
| `--s3-path-style` | | Use path-style S3 addressing (required by most S3-compatible endpoints, e.g. MinIO) | No |
| `--s3-ca-cert` | | PEM CA bundle to pin TLS trust for the S3 endpoint; empty uses the system trust store | No |
| `--s3-allow-insecure` | | Allow a plaintext `http://` `--s3-endpoint` (development only). Without it an `http://` endpoint is a config error, because on a plaintext link an attacker can drop listing entries and forge Object Lock / checksum headers and the scan would still exit clean | No |
| `--immudb-host` | | immudb REST gateway host | When `--anchor-type=immudb` |
| `--immudb-port` | | immudb REST gateway port | When `--anchor-type=immudb` |
| `--immudb-database` | | immudb database name | When `--anchor-type=immudb` |
| `--immudb-username` | | immudb username | When `--anchor-type=immudb` |
| `--immudb-password` | | immudb password. Prefer `$MPE_IMMUDB_PASSWORD` (see [Passing secrets](#passing-secrets)) | When `--anchor-type=immudb` (or via env/file) |
| `--immudb-password-file` | | Read the immudb password from a file (trailing newline trimmed) | No |
| `--immudb-public-key` |  | Path to PEM-encoded immudb server public key, the anchor's own out-of-band trust root | When `--anchor-type=immudb` |
| `--immudb-ca-cert` | | PEM CA bundle to pin TLS trust for immudb. Unlike the S3 and notary options, an empty value does **not** select the system trust store: with `--immudb-allow-insecure` it selects plain HTTP, and otherwise a CA bundle is required | Yes, unless `--immudb-allow-insecure` |
| `--immudb-allow-insecure` | | Allow a plaintext HTTP connection to immudb (development only) | No |
| `--max-anchor-delay` | | Longest an immudb anchor may have been written after its root was sealed (the root's signed `notary_ts_to`): a span such as `24h` or `7d`, at most `365d` (default: `24h`), or `0` for no limit. A root whose anchor transaction predates it by more than 5 minutes, or was written later than this, is an `anchor-proof` finding. The notary may anchor a root late after an anchor outage, so raise it to cover a real outage or a delayed or re-run anchoring; a longer limit lets a holder of the notary signing key backdate a root by that much. Rejected with `--anchor-type s3` (exit 3), whose roots are held under Object Lock | No |
| `--max-head-age` | | Longest a partition's signed head may be older than the trusted clock (its signed `head_ts`; the trusted clock is `--trusted-now`, default the machine's clock, so a historical `--trusted-now` changes this verdict, see that flag): a span such as `1h` or `7d`, at most `365d` (default: `24h`), or `0` for no limit. The notary re-signs every head at a regular interval, even for an idle partition, so an older head is a `stale-head` finding (exit 2): a replayed (rolled-back) head, a stalled notary, or a decommissioned deployment. The head is still used for the tail check. A rollback no older than the bound is not detected. With `0` the report notes that head freshness was not checked. Applies to both anchor types | No |

#### Notary Proxy and Output

| Option | Alias | Description | Required |
|--------|-------|-------------|----------|
| `--tls-groups` | | TLS key-exchange groups offered to the S3, immudb and notary endpoints. `cnsa` pins the CNSA 2.0 hybrid `SecP384r1MLKEM1024` only (the handshake fails rather than falling back); `default` keeps the Go default (hybrid `X25519MLKEM768` first); or a comma-separated list of group names (`SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, `X25519MLKEM768`, `x25519`, `secp256r1`, `secp384r1`, `secp521r1`). Unknown names are rejected. The server must support the chosen group | No |
| `--notary-url` | | Base URL of the deployment's notary proxy endpoints, e.g. `https://notary.example.com` | Yes |
| `--notary-ca-cert` | | PEM CA bundle to pin TLS trust for the notary proxy; empty uses the system trust store | No |
| `--notary-allow-insecure` | | Allow a plaintext `http://` `--notary-url` (development only). Without it an `http://` URL is a config error (exit 3), because `--notary-auth-header` would be sent in cleartext; with it a warning is printed | No |
| `--notary-auth-header` | | Authorization header value sent on every notary-proxy request, e.g. `Bearer <token>`. Prefer `$MPE_NOTARY_AUTH_HEADER` (see [Passing secrets](#passing-secrets)) | No |
| `--notary-auth-header-file` | | Read the Authorization header value from a file (trailing newline trimmed) | No |
| `--concurrency` | | How many partitions to scan concurrently (default: the smaller of the number of partitions and `2 × GOMAXPROCS`) | No |
| `--max-memory` | | Memory budget for notary responses held at once, e.g. `4GiB` or `512MiB` (binary units; default: `4GiB`). The size cap on each `/leaves` and record-existence response is derived from it and from `--concurrency` and `--root-concurrency`, so a hostile or broken notary proxy cannot make the scan allocate without bound. A response over its cap stops the scan with an error that names these settings (exit 3) and is **never** a finding, so a verdict does not depend on this value. Honest responses are far smaller than the caps; if a healthy scan hits one, raise `--max-memory` or lower `--concurrency`, `--root-concurrency` or `--record-existence-batch-size`. The caps have floors (8 MiB for `/leaves`, 4 MiB for record-existence), so with very high concurrency worst-case memory can exceed the budget | No |
| `--root-concurrency` | | Within one partition, prefetch `/leaves` and record-existence replies for the next K roots while verifying the current one. Roots are still verified strictly in order, so findings and exit codes do not change (default: 4; 1 disables prefetching) | No |
| `--max-roots` | | Stop with an error if one partition has more than this many roots in the window (default: 0, unlimited). The scan streams roots, so memory does not grow with the window; use this only as a guard against an unexpectedly large run | No |
| `--http-timeout` | | Timeout for each HTTP request to the anchor backend and notary proxy, including the body read (default: 5m) | No |
| `--record-existence-batch-size` | | How many record ids to send per record-existence request (default: 500, at most 1000, the notary proxy's per-request limit) | No |
| `--skip-content` | | Skip per-record content verification (step 8): only check that each sealed record exists, not that its stored bytes still hash to the anchored leaf hash. Existence is then as reported by the notary proxy, not proven, and the result is labelled existence-only. Content verification is on by default and reads every record's stored bytes in the window | No |
| `--output` | `-o` | Path to write a counter-example bundle if a discrepancy is found (default: `completeness-counterexample-<UTC timestamp>.mpeb`, e.g. `completeness-counterexample-20261202T150405Z.mpeb`). Never overwrites an existing file. An explicit path is created (empty) before the scan, so one that exists or cannot be created fails at once with exit 3 instead of after a long scan; it is removed again unless a counter-example is written into it (a run killed outright leaves the empty file behind; delete it). The default path is created only if a counter-example is written. After an interruption `--resume` can reuse the path; give a new one if a previous run already wrote a bundle there. Only the first finding that can be pinpointed is bundled | No |
| `--progress` | | Progress reporting: `auto` (default; a live display on a terminal, `plain` otherwise), `tui` (per-partition progress, throughput, estimated time left and live findings), `plain` (a line every 10 seconds by default, for CI and `nohup`) or `none`. Progress goes to stderr, never into the report or `--format json` output | No |
| `--progress-interval` | | How often `--progress=plain` logs a line, e.g. `30s` or `5m` (default: `10s`) | No |
| `--checkpoint` | | File in which to periodically record, per partition, the last fully verified root (`root_id`, root hash, `to_seq`, `notary_ts_to`) and the running counters, so an interrupted run can continue. Written atomically with an integrity checksum. Refuses to overwrite an existing file unless `--resume` is given | No |
| `--resume` | | Continue from the `--checkpoint` file (see [Progress, checkpoints and machine-readable output](#progress-checkpoints-and-machine-readable-output)). The window is taken from the checkpoint when `--from-ts`/`--last`/`--to-ts` are omitted; if given they must match it (so `--last` cannot be reused), and so must the anchor tier, `--skip-content`, the partition set and the verdict bounds `--max-head-age` and (immudb) `--max-anchor-delay`: the effective value is compared, so spelling out the default matches it, while `0` and any other value do not | No |
| `--checkpoint-interval` | | Minimum time between checkpoint writes, e.g. `30s` or `5m` (default: `30s`). The state is also written when a partition finishes and when the scan stops on an error or interrupt | No |
| `--fail-fast` | | Stop at the first finding instead of scanning the whole window, and exit 2. The report is partial (`STOPPED EARLY`; `stopped_early: true` in JSON): totals are lower bounds, and a clean exit never comes from a stopped scan. With `--checkpoint` the run is resumable from the last fully verified root, which re-raises the finding. Intended for CI gates; the default scans to the end | No |
| `--findings-out` | | Stream every finding to this file as NDJSON (one JSON object per line) as it is found, so the file is complete even when the in-memory list is capped. `--findings-out`, `--checkpoint` and an explicit `--output` must name three different files (exit 3 otherwise): the checkpoint's atomic rewrite would replace the findings file, and a counter-example would be dropped | No |
| `--max-findings-in-memory` | | Findings kept in memory for the final report (default: 1000). Beyond that only counts are kept (`0` keeps none); use `--findings-out` for the full list. The exit code, totals and counter-example never depend on this cap | No |
| `--format` | | Report format: `text` (default) or `json`. JSON is one object on stdout (fields listed under [Progress, checkpoints and machine-readable output](#progress-checkpoints-and-machine-readable-output)); the window line and warnings go to stderr | No |

Every PEM key file (`--notary-public-key`, `--immudb-public-key`) is capped at 1 MiB, and every
secret file (the `-file` options below) at 64 KiB; an oversized file is rejected rather than truncated. Only the explicit `--s3-access-key-id`/
`--s3-secret-access-key` (plus optional `--s3-session-token`) flags are used for S3 credentials — the standard AWS environment/profile
credential chain is deliberately **not** consulted, so `$AWS_ACCESS_KEY_ID` in the examples below is
just a shell convention for passing the value, not an implicit fallback.

#### Passing secrets

Values given as command-line arguments are visible to other local users through `ps` or `/proc`,
and end up in shell history and CI logs. For the secrets (`--immudb-password`,
`--s3-secret-access-key`, `--s3-session-token`, `--notary-auth-header`) prefer one of:

- an environment variable: `MPE_IMMUDB_PASSWORD`, `MPE_S3_SECRET_ACCESS_KEY`,
  `MPE_S3_SESSION_TOKEN`, `MPE_NOTARY_AUTH_HEADER`; or
- a file via `--immudb-password-file`, `--s3-secret-access-key-file`,
  `--s3-session-token-file`, `--notary-auth-header-file` (a trailing newline is trimmed; a missing or unreadable file is a
  configuration error, exit 3).

Precedence: the flag, then the environment variable, then the `-file` option. Secret values are
never printed in `--help` or in error output.

Network reads are bounded: buffered response bodies (S3 objects, immudb JSON) are capped at 64 MiB,
`/leaves` at 10,000 rows per root (the notary service's own limit), and record-existence replies at
the number of ids requested plus a small slack, so a few extra or duplicate rows still reach
the step 8 reconciliation instead of aborting the scan. Every HTTP client has a timeout (five minutes by default, set with `--http-timeout`)
that includes the body read, deliberately generous because large leaf sets stream. None of these
limits can raise a finding on a healthy deployment.

### Partitions

Partitions are a scaling detail of the deployment, so you do not have to know how many there are.
Without `--partitions`, the scan reads the head root of partition 0, checks its signature against
the pinned notary key, takes the `partition_count` the notary signed into it, and scans partitions
`0..N-1`. If the roots it then walks attest a larger count (a partition was added since), it widens
the set once and scans again. If partition 0 has no head at all (never anchored, or the head was
deleted), its head is unusable (malformed, or not verifying under the pinned key), or its head root is validly signed but attests no
`partition_count` of at least 1, the count cannot be determined and the scan aborts with exit 3
rather than guess a single partition; pass `--partitions` explicitly. The report says which set was used (`Partitions: all (0..N-1, ...)`)
and findings still name the partition and offset. Because the count is signed, a partition whose
roots an attacker removed entirely is still expected, and shows up as a `partition-coverage` finding
instead of silently dropping out of a list you wrote yourself. An attested count above 4096 is refused
(use `--partitions`).

Use `--partitions` for a directed inquiry (`--partitions 29,30,36`). A listed partition that has no roots
and no head is checked against the `partition_count` signed into the root that partition 0's verified head names: inside that count it is a
`partition-coverage` finding, and if no verified count can be obtained the scan aborts with exit 3 (unless partition 0 is itself
being scanned, in which case a problem with its head root is reported as a finding).

### Time Window

`--from-ts`, `--to-ts` and `--trusted-now` take RFC 3339 with a zone, a bare date (00:00:00 UTC), `now`,
or epoch milliseconds. A time of day without a zone is rejected, not guessed, and so is a non-zero number below 1e11
(almost certainly epoch seconds) or above 253402300799999 (the end of year 9999, almost certainly microseconds or nanoseconds). `--trusted-now` also may not be more than 5 minutes ahead of the machine's clock unless
`--allow-future-trusted-now` is given (see below). `--last 7d` is shorthand for a window of that length ending at
`--to-ts` (default now). There is deliberately no default start. Every run prints the resolved window as
`Window: <start> .. <end> (end exclusive)  [<ms>, <ms>) ms`, so a clean result states what period it covers.

### Scaling and Limits

The scan has no cap on the number of records in a window; a whole day is a valid window however many
events it holds. The scan streams: it reads each partition's roots in order and keeps only the previous
root, the running counters and one root's leaves, so memory does not grow with the length of the window.
The limits that exist are per batch, about time, or opt-in:

- **10,000 leaves per batch root.** The notary refuses to serve more than 10,000 leaves for one root
  (a limit of the deployment, not an `mpe` flag), and the scan fails with an error rather than
  truncating, so a window is never partially verified without saying so.
- **Roots per partition.** Unlimited by default. `--max-roots N` makes the scan stop with an error when
  a partition exceeds N roots in the window, for operators who want a guard against a runaway run.
- **Time.** Each root costs one `/leaves` request and at least one record-existence request, and content
  verification (the default) reads every record's stored bytes in the window. Large windows take hours,
  not minutes. Use `--progress` to see where a run is (see below).
- **Memory.** Per partition, one root, one root's leaves and one record-existence reply.
  `--max-memory` bounds the notary's responses only; anchor responses are separately capped
  (1 MiB per S3 root or head object, 64 MiB per immudb response). Findings are
  held in memory only up to `--max-findings-in-memory` (default 1000); past that only counts are kept.
  Record bytes are not retained: a counter-example bundle re-fetches what it needs. Partitions are
  scanned `--concurrency` at a time (default the smaller of the partition count and `2 × GOMAXPROCS`).

The number of roots in a window depends on the notary's batching, so the scan reports the count of roots
it walked (`roots walked`); use a short trial window to estimate a long one.

#### Sizing rule of thumb

Cost is dominated by requests: about one `/leaves` request plus one record-existence request per root,
per partition. Estimate the roots in your window from a trial run, multiply by the round-trip time of
those requests, and divide by `--concurrency × --root-concurrency` to get the order of magnitude of the
wall-clock time. Raise `--root-concurrency` when each partition is latency-bound, raise
`--concurrency` when you have many partitions, and lower either if the notary or the anchor backend
shows load. `--http-timeout` should exceed the time the notary needs to stream your largest root.

#### Progress, checkpoints and machine-readable output

- `--progress` reports, per partition, roots done, records counted and verified, bytes read, findings so
  far and the `notary_ts_to` reached, with an estimate of time left from the position within the window.
  `auto` shows a live display on a terminal and falls back to `plain` lines when output is redirected.
  The live display (`tui`) redraws in place on stderr with an overall bar, throughput, time left, a row
  per running partition and the latest findings; it is erased when the scan ends so the report prints
  cleanly. `plain` writes one `progress: ...` line of `key=value` fields every `--progress-interval`
  (no escape codes, safe for CI logs and `nohup.out`). The time-left estimate extrapolates from how far
  through the window the partitions have got (the `notary_ts_to` of the roots checked and verified so
  far), so it is `unknown` until the first root is processed and is approximate when roots are unevenly
  sized. `none` turns progress off.
- `--checkpoint FILE` records progress periodically. After an interruption or a late failure, run the
  same command with `--resume` to continue instead of starting over; the window may be omitted, as it
  is read from the checkpoint. What is recorded per partition is the last root that is *fully*
  verified: its own checks and every record of its batch, in order, even though the scan prefetches
  ahead of that point. On resume, the boundary root is re-read from the anchor and compared with the
  stored hash, `to_seq` and `notary_ts_to`, and the next root's chain link is checked against it, so a
  root altered, replaced or deleted between runs is a finding. Roots before the boundary are not read
  again; a partition that had finished is reused as is.
  - The verdict combines every segment. Findings raised before the boundary count toward the totals
    and the exit code, so a tamper found in an earlier run still fails the resumed scan. Their details
    are in the findings stream of the run that found them: give each run its own `--findings-out`
    (an existing file is never overwritten). A finding on a root re-scanned after the boundary can
    appear in both streams, but it is counted once.
  - The report is labelled `RESUMED`, lists the runs (started, interrupted or complete, findings
    file) and marks each partition resumed after a given root or carried over whole. `--format json`
    carries the same as `resumed`, `segments` and per-partition `resumed_after_root`.
  - The checkpoint file is not evidence the anchor can vouch for: it is local state of the verifier
    and its checksum only detects damage. Keep it with the same care as the findings stream, and
    re-run from scratch if you doubt it. It records a hash of the target it was written against
    (anchor endpoint, bucket or database, notary URL, pinned notary key ids, pinned immudb state key; never credentials), and
    `--resume` refuses a checkpoint from a different target. The retention check on a resumed run uses its own
    `--trusted-now`.
  - A resume must also use the same verdict bounds as the run that wrote the checkpoint. A partition carried
    over whole keeps the verdict it was given, and the roots before the boundary are not judged again, so a
    different `--max-head-age` (the head freshness bound) or, on immudb, `--max-anchor-delay` would mix
    verdicts judged against two standards: a looser `--max-head-age` would keep an earlier run's `stale-head`,
    and a stricter one would never re-judge a head the earlier run accepted. The checkpoint records each
    bound's effective value, so `--resume` refuses a different one and names both; spelling out the default
    is the same as omitting it. To change a bound, start a new scan. `--trusted-now` is not pinned: it
    defaults to the current time, so each segment is judged at its own clock, as two separate scans would be.
- `--format json` fields: `result` (`ok`, `ok_existence_only` or `failed`), `exit_code`, `window_from_ms`,
  `window_to_ms`, `anchor_tier`, `all_partitions`, `partitions_walked`, `roots_walked`,
  `leaves_censused`, `content_verified`, `records_content_verified`, `non_leaf_offsets`,
  `attested_partition_count`, `unscanned_partitions`, `partitions[]`, `notes[]`, `findings_total`,
  `findings_by_kind`, `findings_truncated`, `findings[]` (a capped sample), `stopped_early`, `aborted`,
  `resumed`, `checkpoint`, `segments[]`, `findings_out` and `counter_example`. Each `partitions[]` entry also carries `resumed_after_root`, `resumed_after_notary_ts_to` and `restored` when it was resumed or carried over from a checkpoint. Slices and maps are
  always present (empty, never null), except `checkpoint` and `segments[]`, which appear only when
  `--checkpoint` is used, and `findings_out` and `counter_example`, which appear only when set. Strings are JSON-escaped, so `<`, `>` and `&` appear as `\u003c`, `\u003e` and
  `\u0026`.
- `--findings-out FILE.ndjson` writes each finding as it is found. `--format json` prints the final
  report as JSON for scripts. Exit codes are the same for every format.

For a window that is still too slow or too large for one run:

- Raise `--concurrency` and `--root-concurrency` if the backends can take the load; lower
  `--concurrency` (for example `1`) to reduce load.
- Split the window into consecutive runs, for example one per hour, using `--from-ts` and `--to-ts`.
  Windows are end-exclusive, so adjacent windows neither overlap nor leave a gap.
- Use `--partitions` to scan a subset of partitions in each run.
- Use `--skip-content` to check that every sealed record exists without reading its stored bytes. This
  removes most of the data transferred, and the result is labelled existence-only.

### Examples

#### Scan the Last Day, Every Partition (S3)

```bash
export MPE_S3_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY"   # read from the environment, not argv
mpe audit completeness --last 24h \
  --notary-public-key notary-public-key.pem \
  --anchor-type s3 --s3-bucket example-anchor-bucket --s3-region us-east-1 \
  --s3-access-key-id "$AWS_ACCESS_KEY_ID" \
  --notary-url https://notary.example.com
```

#### Scan One Partition Against S3

```bash
export MPE_S3_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY"
mpe audit completeness \
  --partitions 0 --from-ts 2025-01-01 --to-ts 2025-01-02 \
  --notary-public-key notary-public-key.pem \
  --anchor-type s3 --s3-bucket example-anchor-bucket --s3-region us-east-1 \
  --s3-access-key-id "$AWS_ACCESS_KEY_ID" \
  --notary-url https://notary.example.com
```

#### Scan Several Partitions Against immudb, With a Bearer Token

```bash
mpe audit completeness \
  --partitions 0-3 --from-ts 2025-01-01T00:00:00Z --to-ts 2025-01-02T00:00:00Z \
  --notary-public-key notary-public-key.pem \
  --anchor-type immudb --immudb-host immudb.example.com --immudb-port 8080 \
  --immudb-database defaultdb --immudb-username notary --immudb-password-file /run/secrets/immudb-password \
  --immudb-ca-cert immudb-ca.pem --immudb-public-key immudb-public-key.pem \
  --notary-url https://notary.example.com --notary-auth-header-file /run/secrets/notary-token   # file holds: Bearer <token>
```

#### Checkpoint a Long Scan and Resume It

```bash
export MPE_S3_SECRET_ACCESS_KEY="$AWS_SECRET_ACCESS_KEY"
common=(--notary-public-key notary-public-key.pem
  --anchor-type s3 --s3-bucket example-anchor-bucket --s3-region us-east-1
  --s3-access-key-id "$AWS_ACCESS_KEY_ID" --notary-url https://notary.example.com)

mpe audit completeness --from-ts 2025-01-01 --to-ts 2025-01-02 "${common[@]}" \
  --checkpoint day.ckpt --findings-out run1.ndjson
# ... interrupted (Ctrl-C, outage, reboot) ...
mpe audit completeness --resume "${common[@]}" \
  --checkpoint day.ckpt --findings-out run2.ndjson    # the window comes from day.ckpt
```

### Exit Codes

| Code | Description |
|------|-------------|
| 0 | Clean scan: every enumerated root, batch, and record checked out |
| 2 | One or more discrepancies found; see the pinpointed finding(s) and, when a pinpoint is available, the written counter-example bundle |
| 3 | Configuration error, key load error, an internal error in the verifier (a crash), or a scan infrastructure failure before any finding was raised. With `--format json`, exit 3 prints `{"result":"error","exit_code":3,"error":"..."}` on standard output when nothing else was written there. A tamper finding is exit 2 without exception, even if the scan later fails or is interrupted (the report is then marked `ABORTED`, `aborted: true` in JSON, and its counts are lower bounds). |

An interrupt (Ctrl-C or SIGTERM) or an infrastructure failure stops the scan. With no finding raised
yet it exits 3; if findings were already raised they are still reported and the exit code is 2 (the
report is marked `ABORTED`). A failed write to `--findings-out` happens only after a finding was raised, so it still exits 2: the error is reported on stderr, the report ends with a warning that the findings file is `INCOMPLETE` (it holds at most the first findings of that run, the last possibly cut short), and the findings that could not be saved are counted in the report. A file that is merely shorter than the total, with no write error, belongs to a resumed scan: earlier runs wrote the rest to their own findings files. A failure only when closing that file after the scan, with findings already raised, also exits 2 and warns that the file may be incomplete. In every case the findings
stream is flushed and the checkpoint is written at the last fully verified root, never past a
finding that could not be saved; if the checkpoint write itself fails, a warning says so instead of
"Checkpoint saved".

### Output

`audit completeness` prints the anchor tier, a partition-by-partition tally of roots walked and
leaves counted, and — on a discrepancy — every finding with its kind, partition, root, and (when
available) its exact `(offset, leaf_index)` pinpoint, ending in the same single, unambiguous
`RESULT:` line convention `audit bundle verify` uses.

```
Window: 2026-12-01T00:00:00Z .. 2026-12-02T00:00:00Z (end exclusive)  [1796083200000, 1796169600000) ms
Anchor tier: s3:provider-trusted-worm
Partitions: all (0..0, from the notary's signed partition_count)
Partitions walked: 1, roots walked: 42, leaves counted: 4096
Records content-verified: 4096
Non-leaf offsets (informational): 8
  partition 0: 42 roots, 4096 leaves
    head age (informational): 1m12s
Note (informational): partitions requested: 1 vs attested partition_count: 1; unscanned: []
Note (informational): partition 0: leading edge verified (predecessor "BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2" precedes the window)
RESULT: OK (exit 0)
```

`Records content-verified` counts the records whose stored bytes were hashed and matched the
anchored leaf hash. Under `--skip-content` that line is replaced by `CONTENT NOT VERIFIED
(--skip-content): ...` and a clean scan ends `RESULT: OK, EXISTENCE ONLY -- content not verified
(exit 0)` rather than `RESULT: OK (exit 0)`, so an existence-only run can never be mistaken for a
content attestation.

The `Note (informational): partitions requested ... vs attested partition_count` line is always
printed. A `leading edge verified` (or `leading edge is a genesis root`) note is printed
per partition as well, on both anchor backends. The sample above shows both.

The `Non-leaf offsets (informational)` line totals the offsets inside the scanned roots, or at the
seams between them, that carry no leaf (see step 4). It is a count, not a finding.

A resumed scan (`--resume`) adds a `RESUMED scan (checkpoint ...)` line before the totals, listing each
run, and suffixes each partition line `(resumed after root ..., notary_ts_to=...)` or `(verified by an
earlier run, carried over from the checkpoint)`. The totals and the verdict cover every run.

A partition line is suffixed ` (idle)` when that partition had zero roots in the requested window
but the anchor's own signed head, which must verify, confirms it is legitimately idle rather than dropped (step 6). Each partition line also shows `head age (informational)`: how long before the trusted clock its head was signed (and `head_age_ms` in `--format json`).

The report can also print informational **notes**. A note is never a
finding and never changes the exit code. They cover: a partition whose head lies outside the window
(expected for any historical-window audit, since the head is the partition's current tip rather than a root in the window; the trailing-edge check ran against the first root after
the window); that head freshness was not checked (`--max-head-age 0`); the partitions scanned versus the widest `partition_count` any scanned root attests, with
the partitions that were not scanned listed (or a statement that no count is attested when every
requested partition is idle); a requested partition that has never anchored (no roots, no head, and at or above the `partition_count` signed into the root partition 0's verified head names); whether the
window's leading edge verified or starts at a genesis root; and, for S3, that delete markers could not
be checked. Notes are capped at 50 per partition, plus a marker that further notes were suppressed.

When step 7 (batch density) or step 8 (record existence or record content) surfaces a finding, `audit completeness`
writes a counter-example bundle to `--output` (default
`completeness-counterexample-<UTC timestamp>.mpeb`, so repeated runs do not collide) and, after the `RESULT:` line, reports where it was written — re-verify it directly with
`mpe audit bundle verify`. Three behaviors to be aware of: the default filename carries a UTC timestamp
(`YYYYMMDDTHHMMSSZ`); the bundle is created exclusively, so `audit completeness` refuses to overwrite an
existing file at the `--output` path (choose a new path or remove the old file); and only the **first**
finding that can be pinpointed is bundled, even when the report lists several:

```
Findings:
  [record-existence] partition=0, root_id=abc123…, offset=104, leaf_index=104, record_id=rec-9f2c: record is absent from the record store but still inside the retention window
RESULT: FAILED (exit 2)
Counter-example bundle written to completeness-counterexample-20261202T150405Z.mpeb (re-verify with: mpe audit bundle verify --public-key <notary-public-key.pem> 'completeness-counterexample-20261202T150405Z.mpeb')
```

Here the record store is the notary's store of access records (the store the notary proxy reads), as distinct from the anchor, which holds only the signed roots.

Re-verifying a written counter-example with `mpe audit bundle verify` exits **1** (`TAMPERED`) for every
finding kind, and never 0: the bundle exists because something failed to verify. For a
`record-content` finding the bundle embeds the modified `record_pb`, so the verifier re-derives the
leaf-hash mismatch itself (with missing or undecodable bytes it is bundled like a `record-existence`
finding). For a `record-existence` finding it carries no record data and names the missing record in
`requested_ids`, so the verifier reports it as missing. For a `batch-density` finding no record is embedded and
inclusion is unprovable. The bundle's `signed_roots` carry the anchored root (and its predecessor when known), so
the root-signature check re-verifies. If the
counter-example cannot be built or written (for example an unwritable `--output` path), a `Warning:`
line is printed to stderr instead; the scan's own `RESULT:` line and exit code are unaffected.

The other finding kinds (`root-signature`, `chain`, `listing-mismatch`, `anchor-proof`, `contiguity`, `anchor-head`, `stale-head`, `tail-truncation`,
`missing-head`, `partition-coverage`, `anchor-delete-marker` and `existence-response`) have no single record to pin, or, for
`existence-response`, would assert an absence that is not real, so no counter-example bundle is written for them.

### Limitations

The residual risks of the design as a whole are listed under [Residual risks](/reference/audit-integrity-spec#residual-risks) in the specification. Two are specific to the completeness scan:

- **Head rollback beyond `--max-head-age` is detected; replay within it is not.** An attacker who can write the anchor store can set the
  head back to an older, genuinely signed one, so that newer roots disappear from the head check, the immudb tail walk and the trailing-edge
  check. The older head carries an older signed `head_ts`, so once it is older than `--max-head-age` (24 hours by default) the scan reports
  `stale-head`. Replaying the newest still-fresh head, or blocking new head writes, hides roots up to that old and is not detected, and a
  notary-key holder can sign any head. A short audit window is exposed for the whole bound: with `--last 1h` and the default 24 hours, a head
  rolled back two hours still passes. A healthy head is never older than the notary's head refresh interval (set by the operator; ask them)
  plus any publication lag, so when auditing a recent window set `--max-head-age` just above that, for example `1h`. A real outage, or a
  decommissioned deployment, also yields a stale head: widen `--max-head-age`, or pass `0` (the report then says freshness was not checked).
- **No cross-run consistency on immudb.** No client state is saved between runs, so there is no consistency proof across runs: whoever holds the
  immudb server signing key can present a different history.

Only an independent witness tier (a second record of the latest root that the anchor writer cannot also roll back) closes the remaining gaps.
