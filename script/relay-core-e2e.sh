#!/usr/bin/env bash
set -euo pipefail

if [[ $# -gt 1 || ($# -eq 1 && $1 != --vectors-only) ]]; then
  echo "usage: $0 [--vectors-only]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_REPO="${BEAMFALL_CORE_REPO:-"$ROOT/../beamfall"}"
[ -d "$CORE_REPO" ] || { echo "core repo not found: $CORE_REPO" >&2; exit 1; }

CORE_REPO="$(cd -P "$CORE_REPO" && pwd -P)"
check_core() {
  local root revision changes
  root="$(git -C "$CORE_REPO" rev-parse --show-toplevel)"
  if [[ "$root" != "$CORE_REPO" ]]; then
    echo "expected a Core Git checkout at $CORE_REPO" >&2
    exit 1
  fi
  revision="$(git -C "$CORE_REPO" rev-parse --verify 'HEAD^{commit}')"
  changes="$(git -C "$CORE_REPO" status --porcelain --untracked-files=all --ignore-submodules=none)"
  if [[ -n "$changes" || "$revision" != "${core_revision:-$revision}" ]]; then
    echo "Core checkout must stay clean and at the same commit throughout the relay check" >&2
    exit 1
  fi
  core_revision="$revision"
}

core_revision=
check_core
echo "Core commit: $core_revision"

compare_vector_pair() {
  if ! cmp "$1" "$2"; then
    echo "shared relay vector missing or different: $1 vs $2" >&2
    exit 1
  fi
}

compare_vector_pair \
  "$ROOT/contracts/protocol/v1/vectors.json" \
  "$CORE_REPO/internal/remoteaccess/testdata/relay_vectors_v1.json"
compare_vector_pair \
  "$ROOT/contracts/protocol/v1/hmac-token-v2-vectors.json" \
  "$CORE_REPO/internal/remoteaccess/testdata/relay_hmac_token_v2_vectors.json"

if [[ $# -eq 1 ]]; then
  echo "vectors match: $CORE_REPO"
  exit 0
fi

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
BIN_DIR="${BEAMFALL_E2E_BIN_DIR:-$scratch}"
mkdir -p "$BIN_DIR"

go build -o "$BIN_DIR/relayd" "$ROOT/cmd/relayd"
(
  cd "$CORE_REPO"
  go build -o "$BIN_DIR/beamfall" ./cmd/beamfall
)

check_core
BEAMFALL_RELAY_CORE_E2E=1 \
BEAMFALL_RELAYD_BIN="$BIN_DIR/relayd" \
BEAMFALL_CORE_BIN="$BIN_DIR/beamfall" \
go test -count=1 -run '^(TestRelayCoreRealBinaryE2E|TestCoreConnectsFromConnectionFile|TestQUICPausedReaders)$' ./internal/e2e ./internal/relay -v | tee "$scratch/test.log"

# go test exits successfully when a filter selects nothing or a test skips.
for name in TestRelayCoreRealBinaryE2E TestCoreConnectsFromConnectionFile TestQUICPausedReaders; do
  grep -q "^--- PASS: $name " "$scratch/test.log" || {
    echo "required slow-lane test did not pass: $name" >&2
    exit 1
  }
done
check_core
