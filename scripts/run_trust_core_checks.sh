#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${OS:-}" == "Windows_NT" ]] || uname -s | grep -Eiq "mingw|msys|cygwin"; then
  echo "run_trust_core_checks: use scripts/run_trust_core_checks.ps1 on Windows for MSVC-compatible checks." >&2
  exit 2
fi

first_available_cmd() {
  for candidate in "$@"; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      echo "${candidate}"
      return 0
    fi
  done
  return 1
}

CARGO_CMD="$(first_available_cmd cargo cargo.exe || true)"
JULIA_CMD="$(first_available_cmd julia julia.exe || true)"
ZIG_CMD="$(first_available_cmd zig zig.exe || true)"

if [[ -z "${CARGO_CMD}" ]]; then
  echo "run_trust_core_checks: missing required command: cargo/cargo.exe" >&2
  exit 1
fi
if [[ -z "${JULIA_CMD}" ]]; then
  echo "run_trust_core_checks: missing required command: julia/julia.exe" >&2
  exit 1
fi

cd "${ROOT_DIR}"

echo "run_trust_core_checks: cargo test -q"
"${CARGO_CMD}" test -q

echo "run_trust_core_checks: cargo test --features network -q"
"${CARGO_CMD}" test --features network -q

echo "run_trust_core_checks: julia --project=./julia julia/test/runtests.jl"
"${JULIA_CMD}" --project=./julia julia/test/runtests.jl

if [[ -n "${ZIG_CMD}" ]]; then
  echo "run_trust_core_checks: cd tools/zig && zig build test"
  (cd tools/zig && "${ZIG_CMD}" build test)
  # Anchor/witness fixtures are deterministic (test-only seeds in
  # gen_zig_fixtures); regeneration must not drift, and the Zig CLI
  # must verify anchor + rotation + witness co-signature offline
  # against root/witness keys supplied from outside the files.
  echo "run_trust_core_checks: anchor/witness fixture drift + Zig CLI"
  "${CARGO_CMD}" run --quiet --bin gen_zig_fixtures
  git diff --exit-code -- fixtures/anchor_direct.json fixtures/anchor_legacy.json fixtures/anchor_rotated.json fixtures/witness_genesis.json fixtures/witness_growth.json fixtures/witness_policy.json fixtures/witness_equivocation.json fixtures/witness_monitor_state.json
  (cd tools/zig && "${ZIG_CMD}" build run -- verify --require-chain ../../fixtures/audit_chain_sample.jsonl --anchor ../../fixtures/anchor_rotated.json --root-key-hex ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c)
  (cd tools/zig && "${ZIG_CMD}" build run -- verify --require-chain ../../fixtures/audit_chain_sample.jsonl --anchor ../../fixtures/anchor_direct.json --root-key-hex ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c --witness ../../fixtures/witness_growth.json --witness-key-hex d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da)
  # Verifier-chosen policy: quorum/freshness, monitor observation and
  # portable equivocation evidence, all offline under the fixture policy.
  (cd tools/zig && "${ZIG_CMD}" build run -- verify-policy --policy ../../fixtures/witness_policy.json --anchor ../../fixtures/anchor_direct.json --tip e9f9d76f205895e051e182d3d1bd64605e9a2fda73cf88e3f1714901a8716db1 --count 2 --now-utc-ms 1771845408900 ../../fixtures/witness_growth.json)
  (cd tools/zig && "${ZIG_CMD}" build run -- verify-monitor --policy ../../fixtures/witness_policy.json --state ../../fixtures/witness_monitor_state.json --anchor ../../fixtures/anchor_direct.json --tip e9f9d76f205895e051e182d3d1bd64605e9a2fda73cf88e3f1714901a8716db1 --count 2 --now-utc-ms 1771845408900 ../../fixtures/witness_growth.json)
  (cd tools/zig && "${ZIG_CMD}" build run -- verify-equivocation --policy ../../fixtures/witness_policy.json ../../fixtures/witness_equivocation.json)
else
  if [[ "${NEXO_ALLOW_MISSING_ZIG:-0}" == "1" ]]; then
    echo "run_trust_core_checks: zig not found in PATH, skipping zig build test (NEXO_ALLOW_MISSING_ZIG=1)"
  else
    echo "run_trust_core_checks: zig not found in PATH. Install zig or set NEXO_ALLOW_MISSING_ZIG=1 to skip locally." >&2
    exit 1
  fi
fi

echo "run_trust_core_checks: ok"
