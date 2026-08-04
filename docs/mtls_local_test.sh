#!/usr/bin/env bash
# Reproducible command set for building/testing the mTLS client-verify patch
# (docs/mtls_client_verify.md) in complete isolation from the live pingap
# process. Every subcommand here has been run and verified at least once --
# do not add a step to this file without running it first (a script with an
# unverified command isn't actually "guaranteed identical execution").
#
# Usage: ./docs/mtls_local_test.sh <subcommand>
#   build   - cargo build --release, verified working (2026-08-04, 1m32s)
#
# Subcommands below this line are not yet implemented -- see
# docs/mtls_client_verify.md "Testing plan" for what's still needed
# (test CA + client cert, scratch conf dir, dummy upstream, foreground run).

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Stable, session-independent protoc (etcd-client, a hard dep of
# pingap-config unrelated to the mTLS diff, needs this; not installed system-
# wide on this host as of 2026-08). Do NOT point this at a scratchpad path --
# scratchpads are ephemeral per-session and this script must keep working
# after the session that wrote it is gone.
PROTOC_BIN="/home/webcash/setup/pingap-test/protoc/bin/protoc"

check_prereqs() {
  if ! command -v pkg-config >/dev/null || ! pkg-config --exists openssl; then
    echo "ERROR: system openssl not found via pkg-config." >&2
    echo "  OPENSSL_NO_VENDOR=1 (used below) requires it -- without it," >&2
    echo "  the vendored openssl-sys build needs perl-FindBin + cmake," >&2
    echo "  neither installed on this host as of 2026-08." >&2
    exit 1
  fi
  if [[ ! -x "$PROTOC_BIN" ]]; then
    echo "ERROR: protoc not found at $PROTOC_BIN" >&2
    echo "  Set PROTOC to a valid protoc binary and re-run, or extract" >&2
    echo "  the vendored copy at /home/webcash/setup/pingap-test/protoc.zip" >&2
    exit 1
  fi
  local cargo_count
  cargo_count=$(pgrep -c cargo 2>/dev/null || echo 0)
  if [[ "$cargo_count" -gt 5 ]]; then
    echo "NOTE: $cargo_count concurrent cargo processes detected --" >&2
    echo "  using an isolated CARGO_TARGET_DIR to avoid lock contention." >&2
    export CARGO_TARGET_DIR="/tmp/cc-mtls-test-$$"
  fi
}

cmd_build() {
  check_prereqs
  echo "== cargo build --release (OPENSSL_NO_VENDOR=1, PROTOC=$PROTOC_BIN) =="
  OPENSSL_NO_VENDOR=1 PROTOC="$PROTOC_BIN" cargo build --release
  local bin="${CARGO_TARGET_DIR:-target}/release/pingap"
  echo "== binary =="
  ls -la "$bin"
  "$bin" --version
  echo "OK: built at $bin -- never copied to /usr/local/bin/pingap by this script."
}

case "${1:-}" in
  build) cmd_build ;;
  *)
    echo "Usage: $0 {build}" >&2
    exit 1
    ;;
esac
