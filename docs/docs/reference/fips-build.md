---
sidebar_position: 6
---

# FIPS Build of `mpe`

An auditor who must run the verifier on a FIPS 140-3 cryptographic module should use the **FIPS release variant** of `mpe`. It is the same code as the standard release, built with `GOFIPS140=v1.26.0`, which links the frozen **Go Cryptographic Module v1.26.0** instead of the in-tree crypto. [Go's FIPS 140-3 page](https://go.dev/doc/security/fips140) states that this module is covered by [CMVP certificate #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) (FIPS 140-3, Level 1) and CAVP certificate A8028, and that it implements ML-DSA, so [`mpe audit bundle verify`](/reference/cli/audit) can verify ML-DSA-87 signatures inside the validated module boundary. The binary defaults to `GODEBUG=fips140=on`.

:::note
The certificate covers a specific iteration of module v1.26.0, and only some Go releases contain it. Of the releases this module supports, that is Go 1.27.5 and later. Earlier Go 1.27 releases accept `GOFIPS140=v1.26.0` and build without complaint, but link an *earlier iteration* that the certificate does not cover. A binary with the certified iteration reports `GOFIPS140=v1.26.0-cd900eea`; a plain `GOFIPS140=v1.26.0` means the wrong iteration, and `scripts/verify-fips-build.sh` rejects it.

Go's own toolchain metadata can look contradictory here, and it is not. In Go 1.27.x, `$(go env GOROOT)/lib/fips140/inprocess.txt` lists `v1.26.0-cd900eea` and `certified.txt` names the earlier `v1.0.0` module, because the toolchain's `GOFIPS140=certified` alias moves to v1.26.0 only in Go 1.28. That reflects the toolchain's release timing, not the certificate's status, and it is why this build names the module version explicitly (`GOFIPS140=v1.26.0`) instead of using `certified`.

The certificate applies when the module is operated in approved mode. Check its status on the [NIST CMVP site](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) before making a compliance claim.
:::

## Obtain it

Each release publishes, next to the standard archives:

- `mpe-fips_<version>_linux_amd64.tar.gz` and `mpe-fips_<version>_linux_arm64.tar.gz` (listed in `mpe_<version>_checksums.txt`); each holds the binary as `mpe`
- a container image tagged `<tag>-fips` at `ghcr.io/manetu/policyengine`

In the archive names `<version>` has no leading `v` (`1.2.3`); the image tag `<tag>` keeps the release tag as written (`v1.2.3-fips`).

Check the archive against the published checksums:

```bash
sha256sum --check --ignore-missing mpe_<version>_checksums.txt
```

To build it yourself from a release tag with Go 1.27.5 or later:

```bash
make build_fips        # writes target/mpe-fips and checks it
```

or directly:

```bash
GOFIPS140=v1.26.0 CGO_ENABLED=0 go build -o mpe-fips ./cmd/mpe
```

## Verify the build

The commands below use `./mpe-fips`, the name `make build_fips` gives the binary; for a release archive, use `./mpe`. `go version -m` reads the build settings recorded in the binary:

```bash
go version -m ./mpe-fips | grep -E 'GOFIPS140|DefaultGODEBUG'
#   build   DefaultGODEBUG=fips140=on
#   build   GOFIPS140=v1.26.0-cd900eea
```

`scripts/verify-fips-build.sh ./mpe-fips` performs the same check and fails if either line is missing, or if the `GOFIPS140` value is anything other than `v1.26.0-cd900eea` (for example, a build by a Go release that lacks the certified iteration).

## Verify a bundle in FIPS-only mode

`fips140=on` runs the frozen module but still allows other algorithms. To make the process **refuse** any non-approved algorithm, run with `fips140=only`:

```bash
GODEBUG=fips140=only ./mpe-fips audit bundle verify --public-key notary-public-key.pem bundle.mpeb
```

ML-DSA-87 verification and SHA-384 hashing are approved, so a valid bundle verifies identically in this mode.

## What is and is not covered

- The FIPS variant covers the verifier's own cryptography (ML-DSA-87, SHA-384, TLS).
- immudb signs its own `ImmutableState` with ECDSA P-256, so the server-state proof stored beside the ML-DSA-signed envelope uses a classical (not post-quantum) algorithm, though ECDSA P-256 is FIPS-approved. This is an upstream limitation.
- `mpe lint` uses Regal, which relies on OPA's `crypto.md5` builtin. That builtin is not permitted under `fips140=only`, so the lint tests that need it are skipped in that mode.

## In CI

The `Go FIPS` job in `ci.yml` runs `make test_fips` (`GODEBUG=fips140=only go test ./...`), builds the variant with `make build_fips`, and re-runs the audit tests against the frozen v1.26.0 module in FIPS-only mode. `release-go.yml` and `release-docker.yml` build the release variants and check their binaries with the same script before publishing. The container image is checked on its linux/amd64 build; the linux/arm64 image is built from the same source and settings but its binary is not inspected.
