# Producer-generated golden bundles (SYNTHETIC)

Complete verification bundles (`.mpeb`, serialized `VerificationBundle` protobuf
messages) generated with the producer's own implementation (Manetu's **notary
service**, the component that seals and anchors audit records; see the
[Audit Integrity Specification](../../../../../../../docs/docs/reference/audit-integrity-spec.md))
by its test tooling, not by this repository's Go code. The exception is
`unsealed`, which is built by hand. They exist for two audiences:

- **This repository's tests**, so that a divergence between the Go verifier and
  the real producer's envelope, signing and hash layouts fails the build.
- **An auditor writing an independent verifier**, as a conformance suite: a
  correct implementation of the specification gives the verdict in the table
  below for every bundle. The bundles are independent of this repository's code,
  so passing them shows more than agreeing with the Go verifier would.

The primitive known-answer vectors (PAE, hashes, positioned leaves, Merkle trees,
root ids, envelope bytes, S3 digest, immudb entry hash and ALH, signed head) are in
`pkg/audit/verify/testdata/backend-golden/`.

**These are synthetic.** The notary key is a publicly derivable ML-DSA-87 key: its
32-byte seed (`xi`, FIPS 204) is `SHA-256("manetu-synthetic-golden-bundle-key:notary")`.
The immudb state key is a fresh ECDSA P-256 key per generation, because that is what
immudb itself signs with:

| key file                  | algorithm   | used for                                              |
|---------------------------|-------------|-------------------------------------------------------|
| `notary-public-key.pem`   | ML-DSA-87   | the signed-root envelopes (key_id `17f07bd69b4674ac`) |
| `immudb-public-key.pem`   | ECDSA P-256 | the immudb signed state (`state_signature`)           |

You can check the notary key yourself by deriving it from the seed and comparing the
public key with the PEM. Nothing here was signed by a production notary, and these keys
must not be trusted for anything but these tests. ML-DSA signing is randomized
(hedged), and the immudb key and signatures are random per run, so **regenerating the
fixtures does not reproduce the same bytes**: the bundles, `expected.json` and both
public keys are regenerated and committed together. The immudb anchor tier is
classical: immudb signs its own state with ECDSA P-256, so that proof is not
post-quantum even though the envelope stored inside immudb is ML-DSA-87.

All bundles use SHA-384 except `sha256-chain`. There is no per-record signature:
a record is proven by recomputing its leaf hash from the verbatim `record_pb` and
checking its Merkle inclusion under a signed root.

## The cases

Each directory holds `bundle.mpeb`. Verify with

    mpe audit bundle verify --public-key notary-public-key.pem \
        --trusted-now 1790000000000 <extra arguments> <case>/bundle.mpeb

(`1790000000000` is the fixed time the bundles were generated against; it only
matters to the retention floor.) The extra arguments are in the last column.

| case                       | what it covers | exit | extra arguments |
|----------------------------|----------------|------|-----------------|
| `verified`                 | one record under a real signed root, genesis chain | 0 | |
| `tampered-record`          | `record_pb` altered after sealing: the leaf hash no longer matches | 1 | |
| `tampered-root`            | the root payload's `tree_size` altered, signature kept: the signature fails | 1 | |
| `unsealed`                 | a record with no inclusion proof and no root, and no signed roots in the bundle | 1 | |
| `set-verified`             | three records across two roots (a 3-leaf tree exercises odd-node promotion); a third root between them is an extra `signed_roots` entry, so the predecessor chain is contiguous | 0 | |
| `set-tampered`             | a set bundle with one record altered | 1 | |
| `set-heartbeat`            | records either side of an empty (heartbeat) root, which ships so the chain is contiguous | 0 | |
| `sha256-chain`             | a two-root chain entirely under SHA-256 | 0 | |
| `duplicate-same-hash`      | one record id sealed twice with identical content: reported once, informational | 0 | |
| `duplicate-different-hash` | one record id sealed twice with different content: both positions are bundled and each verifies by itself, but the id is an anomaly (rule 7) | 1 | |
| `edge-large-values`        | offsets above 2^53 and a partition number of 2^31-1 | 0 | |
| `immudb-verified`          | immudb anchor: entry hash, ALH binding, signed state | 0 | `--immudb-public-key immudb-public-key.pem --require-anchor immudb` |
| `immudb-mismatched-root`   | a genuine immudb anchor that commits to a *different* root | 1 | `--immudb-public-key immudb-public-key.pem` |
| `s3-verified`              | s3 anchor: `content_digest` binds to the signed root envelope | 0 | `--require-anchor s3 --accept-s3-consistency-only` |
| `s3-consistency-only-refused` | the same consistent s3 anchor, required without the opt-in: it cannot be shown to exist offline, so it fails | 1 | `--require-anchor s3` |
| `s3-mismatched-root`       | s3 anchor bound to a different root (with the opt-in, so the failure is the mismatch) | 1 | `--require-anchor s3 --accept-s3-consistency-only` |
| `unpinned-key` | a root signed by a key that is not pinned: cannot verify (possible key rotation) | 4 |  |
| `rotated-keyring` | the same bundle with the retired key pinned too (a keyring) | 0 | `--public-key retired-notary-public-key.pem` |
| `unpinned-predecessor-require-chain` | a root whose predecessor is signed by an unpinned key: a chain caveat, and it stays exit 4 under `--require-chain` | 4 | `--require-chain` |
| `missing-predecessor` | a root whose predecessor is outside the bundle: a chain caveat | 0 |  |
| `require-chain` | the same bundle under `--require-chain`: the predecessor is not embedded and no bundled root links to it, so it fails | 1 | `--require-chain` |
| `require-chain-mid-chain` | a window onto a longer chain: stays a caveat under `--require-chain` | 0 | `--require-chain` |
| `require-chain-gap` | a hole between two bundled roots: fails under `--require-chain` | 1 | `--require-chain` |
| `forked-chain` | two roots claim the same predecessor (a chain fork) | 1 |  |
| `second-genesis` | a second root of a partition claims genesis | 1 |  |
| `overlapping-ranges` | two roots of a partition seal overlapping offset ranges | 1 |  |
| `position-conflict` | one position sealed into two roots | 1 |  |
| `heartbeat-not-reasserting` | a heartbeat whose covered range does not re-assert its predecessor's | 1 |  |
| `heartbeat-never-sealed` | a heartbeat over the `-1` never-sealed sentinel, which is exempt | 0 |  |
| `relative-retention` | a root with a relative (`P6M`) retention that is satisfied | 0 |  |
| `relative-retention-expired` | a `P30D` retention root older than its floor: a warning, not a failure | 0 |  |
| `retention-unevaluable` | a signed retention duration that does not parse fails closed | 1 |  |

Notes on reading them:

- `s3-verified` verifies a *binding* only: the verifier never contacts S3, so
  `mpe audit bundle verify` reports `CONSISTENT`, not `VERIFIED`. Because the digest is
  derived from the bundle itself, whoever builds a bundle can attach a consistent anchor
  to an object that was never written, so a *required* s3 anchor passes only when the
  auditor accepts that with `--accept-s3-consistency-only` (`s3-consistency-only-refused`
  is the same bundle without it).
- A bundle in which no root has a predecessor (`verified`, `unsealed`, `edge-large-values`
  and the other single-root cases) reports `Chain continuity: CAVEAT`: no link was checked,
  so continuity with earlier roots is not shown. `OK` is reserved for bundles in which at
  least one link was compared (`set-verified`, `set-tampered`, `set-heartbeat`,
  `sha256-chain`).
- `unsealed` is a record with no signed root. A producer does not emit one, so it
  is built by hand to pin the verdict.
- `duplicate-different-hash`: one record id sealed at two positions with different
  bytes. Each position carries the bytes that were sealed there, so that only the
  duplicate-id rule fails.
- `tampered-root` fails the signature check because the signature covers the exact
  payload bytes; the payload was edited without re-signing.
- The partition in `edge-large-values` is 2^31-1, the largest partition number the
  bundles exercise. The primitive vectors cover a partition of 2^32-1 for the
  positioned leaf and the root id.

## `expected.json`

For each case, the stdout and exit code the generating (reference) verifier printed when
the bundle was generated, the extra CLI arguments used (`args`) and a one-line `doc`,
generated at `trusted_now` = `1790000000000`. The `stdout` is that verifier's own output,
not this CLI's, so its wording and the detail lines may differ from `mpe audit bundle verify`.
Compare verdicts, not wording: `backend_golden_test.go` asserts
that the exit code matches and that these verdicts match the recorded ones, line for
line: each `Record <id>: <STATUS>`, the root-signature verdict, the chain
continuity verdict and the immudb and s3 anchor verdicts. Details, hashes, counts,
the advisory notes and the closing headline are each implementation's own wording
and are not compared.

## Not covered

- immudb headers of version 0 or with more than one entry (the vectors in `pkg/audit/verify/testdata/spec-vectors`
  cover version 0 and multi-entry transactions, computed from the specification).
- Key rotation (a pinned keyring of more than one key) and an unpinned `key_id`. These are covered by tests
  that build a rotated chain with fixed-seed test keys (`pkg/audit/verify/unknown_key_test.go`,
  `cmd/mpe/subcommands/audit/bundle/unknown_key_test.go`), not by a stored golden bundle.
- A signed head inside a bundle (bundles do not carry heads); a signed head is in
  the primitive vectors.

## Provenance and regeneration

Produced by the producer's test tooling, which is not part of this repository.
Signing is randomized (see above), so regenerating produces different bytes: the
files are regenerated and committed together. Do not hand-edit them. A change to these files without a deliberate
change of the format is a regression.
