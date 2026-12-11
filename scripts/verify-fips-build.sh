#!/usr/bin/env bash
#
#  Copyright © Manetu Inc. All rights reserved.
#
# Verify that an mpe binary was built against the certified iteration of the Go
# Cryptographic Module v1.26.0 and that FIPS 140-3 mode is on by default.
# Usage: scripts/verify-fips-build.sh <path-to-mpe>
set -euo pipefail

bin=${1:?usage: $0 <path-to-mpe>}
info=$(go version -m "$bin")

# Here-strings, not `echo | grep -q`: with pipefail, grep -q exiting early can
# make the writer die of SIGPIPE and fail the check spuriously.
grep -q 'GOFIPS140=v1\.26\.0' <<<"$info" ||
  { echo "FAIL: $bin was not built with GOFIPS140=v1.26.0" >&2; grep -i -E 'fips|^.*go1' <<<"$info" >&2; exit 1; }
# Go 1.27.5 and later link v1.26.0 as the snapshot v1.26.0-cd900eea (see
# lib/fips140/v1.26.0.txt in GOROOT), the iteration Go documents as covered by
# the CMVP certificate. An earlier Go release also accepts GOFIPS140=v1.26.0, but
# links an earlier iteration that the certificate does not cover, and reports
# plain v1.26.0. (docs/docs/reference/fips-build.md explains why the toolchain's
# own lib/fips140/inprocess.txt can still list this snapshot.)
grep -Eq 'GOFIPS140=v1\.26\.0-cd900eea([[:space:]]|$)' <<<"$info" ||
  { echo "FAIL: $bin does not link the certified iteration v1.26.0-cd900eea of module v1.26.0; build with Go >= 1.27.5" >&2; grep -i -E 'fips|^.*go1' <<<"$info" >&2; exit 1; }
grep -q 'DefaultGODEBUG=.*fips140=on' <<<"$info" ||
  { echo "FAIL: $bin does not default to fips140=on" >&2; exit 1; }

echo "OK: $bin links the certified iteration v1.26.0-cd900eea of the Go Cryptographic Module (fips140=on by default)"
grep -E '^\s*build\s+(GOFIPS140|DefaultGODEBUG)=' <<<"$info" || true
