#!/usr/bin/env bash
# One-command offline audit for a stranger.
#
#   bash scripts/audit_offline.sh [output_dir]
#
# What it proves, with numbers, without network:
#   1. The Zig verifier builds reproducibly: two clean builds in two
#      different directories, stripped of debug paths (the only bytes
#      that differed), produce a byte-identical nexo-audit binary.
#      Both SHA-256 hashes are printed and must match.
#   2. The Zig verifier test suite passes (spec vectors included).
#   3. The verifier accepts the shipped samples offline: audit
#      sample, chained sample, rotated anchor, witness co-signature,
#      verifier-chosen policy quorum, monitor observation and
#      portable equivocation evidence -- keys always from outside
#      the files, exactly as CI invokes them.
#   4. The street receipt selftest passes (create/verify/tamper/
#      refusal), so the receipt a worker holds is checked by the
#      same command an auditor runs.
#
# What it does NOT prove, declared in the report it writes:
#   reproducible is not pure. It does not prove the compiler is
#   honest, the auditor's machine is clean, the source is what the
#   reader thinks it is, or that any independent witness exists.
#   Independent witnesses in production today: 0. This command
#   proves mechanism a stranger can rerun, not social independence.
#
# Requirements: zig 0.16.0 (the CI version; another version refuses
# by name unless NEXO_AUDIT_ALLOW_ZIG_VERSION=1, and the report then
# says so), strip, sha256sum/shasum/openssl. No network is used:
# builds run with local caches inside temp dirs.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$ROOT_DIR/audit-out}"
EXPECTED_ZIG="0.16.0"

die() { echo "AUDIT RECUSADO: $*" >&2; exit 1; }

# Tool discovery, same posture as check_readme_consistency.sh: a
# missing PATH entry must not read as absence when the tool is on disk.
for tool_dir in "$HOME/.cargo/bin" "$HOME/.juliaup/bin" "$HOME/.local/bin"; do
  if [[ -d "$tool_dir" ]]; then
    case ":$PATH:" in
      *":$tool_dir:"*) ;;
      *) PATH="$tool_dir:$PATH" ;;
    esac
  fi
done
if ! command -v zig >/dev/null 2>&1; then
  for zig_candidate in "$HOME"/workspace/tools/zig-*/zig /usr/local/bin/zig; do
    if [[ -x "$zig_candidate" ]]; then
      PATH="$(dirname "$zig_candidate"):$PATH"
      break
    fi
  done
fi
export PATH

command -v zig >/dev/null 2>&1 || die "zig nao encontrado; instale zig $EXPECTED_ZIG"
command -v strip >/dev/null 2>&1 || die "strip nao encontrado; sem ele nao declaro build reproduzivel"

ZIG_VERSION="$(zig version)"
ZIG_VERSION_NOTE="zig $ZIG_VERSION (versao do CI)"
if [[ "$ZIG_VERSION" != "$EXPECTED_ZIG" ]]; then
  if [[ "${NEXO_AUDIT_ALLOW_ZIG_VERSION:-0}" == "1" ]]; then
    ZIG_VERSION_NOTE="zig $ZIG_VERSION (DIFERE do CI $EXPECTED_ZIG; aceito por NEXO_AUDIT_ALLOW_ZIG_VERSION=1)"
  else
    die "zig $ZIG_VERSION difere do CI ($EXPECTED_ZIG); reproduzibilidade e declarada para $EXPECTED_ZIG. Use NEXO_AUDIT_ALLOW_ZIG_VERSION=1 para auditar mesmo assim, com a diferenca no relatorio."
  fi
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -- "$1" | awk '{print $NF}'
  else
    die "nenhuma ferramenta de SHA-256 encontrada"
  fi
}

mkdir -p "$OUT_DIR"
REPORT="$OUT_DIR/audit-report.txt"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

checks_passed=0
declare -a check_lines=()
record() {
  checks_passed=$((checks_passed + 1))
  check_lines+=("ok $checks_passed - $1")
  echo "ok $checks_passed - $1"
}

# --- 1. Reproducible Zig verifier build, twice, different dirs -----
build_verifier() {
  local dest="$1"
  mkdir -p "$dest"
  cp -r "$ROOT_DIR/tools/zig/src" "$ROOT_DIR/tools/zig/build.zig" \
        "$ROOT_DIR/tools/zig/audit_verify.zig" "$dest/"
  (cd "$dest" && SOURCE_DATE_EPOCH=0 zig build -Doptimize=ReleaseSafe \
      --cache-dir .zig-cache --global-cache-dir .zig-global --prefix out)
  cp "$dest/out/bin/nexo-audit" "$dest/nexo-audit.stripped"
  strip "$dest/nexo-audit.stripped"
}

echo "audit: building zig verifier twice in clean dirs (offline)..."
build_verifier "$TMP_DIR/build-a"
build_verifier "$TMP_DIR/build-b"
HASH_A="$(sha256_of "$TMP_DIR/build-a/nexo-audit.stripped")"
HASH_B="$(sha256_of "$TMP_DIR/build-b/nexo-audit.stripped")"
[[ "$HASH_A" == "$HASH_B" ]] \
  || die "build nao reproduziu: $HASH_A != $HASH_B"
record "build reproduzivel do verificador Zig (2 builds limpos, binario stripped byte-identico)"
cp "$TMP_DIR/build-a/nexo-audit.stripped" "$OUT_DIR/nexo-audit"
AUDIT_BIN="$OUT_DIR/nexo-audit"
chmod +x "$AUDIT_BIN"

# --- 2. Zig verifier tests (spec vectors included) ------------------
ZIG_TEST_OUTPUT="$(cd "$ROOT_DIR/tools/zig" && zig test src/verify.zig 2>&1)" \
  || { printf '%s\n' "$ZIG_TEST_OUTPUT"; die "testes do verificador Zig falharam"; }
ZIG_TESTS="$(printf '%s\n' "$ZIG_TEST_OUTPUT" \
  | sed -n 's/^All \([0-9][0-9]*\) tests passed\.$/\1/p' | tail -n1)"
[[ -n "$ZIG_TESTS" ]] || die "nao consegui ler o total de testes Zig"
record "testes do verificador Zig: $ZIG_TESTS/$ZIG_TESTS (vetores da spec incluidos)"

# --- 3. Shipped samples verified offline by the built binary --------
ROOT_KEY="ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
WITNESS_KEY="d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da"
TIP="e9f9d76f205895e051e182d3d1bd64605e9a2fda73cf88e3f1714901a8716db1"
F="$ROOT_DIR/fixtures"

"$AUDIT_BIN" verify "$F/audit_sample.jsonl" >/dev/null
record "amostra de auditoria verificada offline"
"$AUDIT_BIN" verify --require-chain "$F/audit_chain_sample.jsonl" >/dev/null
record "amostra encadeada verificada offline (--require-chain)"
"$AUDIT_BIN" verify --require-chain "$F/audit_chain_sample.jsonl" \
  --anchor "$F/anchor_rotated.json" --root-key-hex "$ROOT_KEY" >/dev/null
record "ancora com rotacao verificada contra chave de fora do arquivo"
"$AUDIT_BIN" verify --require-chain "$F/audit_chain_sample.jsonl" \
  --anchor "$F/anchor_direct.json" --root-key-hex "$ROOT_KEY" \
  --witness "$F/witness_growth.json" --witness-key-hex "$WITNESS_KEY" >/dev/null
record "co-assinatura de testemunha verificada contra chave de fora do arquivo"
"$AUDIT_BIN" verify-policy --policy "$F/witness_policy.json" \
  --anchor "$F/anchor_direct.json" --tip "$TIP" --count 2 \
  --now-utc-ms 1771845408900 "$F/witness_growth.json" >/dev/null
record "quorum/frescor sob politica do verificador verificados"
"$AUDIT_BIN" verify-monitor --policy "$F/witness_policy.json" \
  --state "$F/witness_monitor_state.json" \
  --anchor "$F/anchor_direct.json" --tip "$TIP" --count 2 \
  --now-utc-ms 1771845408900 "$F/witness_growth.json" >/dev/null
record "observacao de monitor verificada (sem rollback, sem conflito)"
"$AUDIT_BIN" verify-equivocation --policy "$F/witness_policy.json" \
  "$F/witness_equivocation.json" >/dev/null
record "evidencia de equivocacao portatil verificada"

# --- 4. Street receipt selftest --------------------------------------
bash "$ROOT_DIR/scripts/street_receipt.sh" selftest >/dev/null
record "recibo de rua (REI): create/verify/adulteracao/recusas"

# --- Report ------------------------------------------------------------
{
  echo "NEXO offline audit report"
  echo "========================="
  echo "command: bash scripts/audit_offline.sh"
  echo "toolchain: $ZIG_VERSION_NOTE"
  echo "verifier binary sha256 (build A, stripped): $HASH_A"
  echo "verifier binary sha256 (build B, stripped): $HASH_B"
  echo "reproducible: yes, byte-identical after strip (debug paths are the only bytes that differ unstripped)"
  echo "zig verifier tests: $ZIG_TESTS/$ZIG_TESTS"
  echo "checks passed: $checks_passed"
  printf '%s\n' "${check_lines[@]}"
  echo ""
  echo "Declared limits:"
  echo "- Reproducible is not pure: this does not prove the compiler is honest,"
  echo "  the auditor machine is clean, or the source is what the reader thinks."
  echo "- Samples are fixtures: they prove verifier behavior, not a live deployment."
  echo "- Independent witnesses in production today: 0. Mechanism proved here"
  echo "  is not social independence; that number changes only when an"
  echo "  independent operator verifies and says so in public."
  echo "- Full counters and the command that reproduces each number:"
  echo "  docs/NEXO_AUDITORIA_OFFLINE.md"
} > "$REPORT"

echo ""
cat "$REPORT"
echo ""
echo "audit_offline: $checks_passed checks passed; report at $REPORT"
