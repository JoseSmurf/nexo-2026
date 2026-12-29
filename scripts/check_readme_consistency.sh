#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
README_PATH="$ROOT_DIR/README.md"

if [[ ! -f "$README_PATH" ]]; then
  echo "README.md not found at $README_PATH"
  exit 1
fi

# Artifact format contract must not rot: the published document, the Rust
# implementation, and the Zig verifier must all carry the same schema
# identifiers, and the README must point at the document.
ARTIFACT_FORMAT_DOC="$ROOT_DIR/docs/NEXO_ARTIFACT_FORMAT_V1.md"
if [[ ! -f "$ARTIFACT_FORMAT_DOC" ]]; then
  echo "docs/NEXO_ARTIFACT_FORMAT_V1.md not found"
  exit 1
fi
for schema_id in audit_record_v2 trace_v4 nexo_audit_chain_anchor_v1 nexo_audit_chain_anchor_rotation_v1 nexo_anchor_witness_cosignature_v1 nexo_anchor_witness_memory_v1 nexo_checkpoint_v1 nexo_spec_vectors_v1 nexo_witness_policy_v1 nexo_witness_equivocation_v1 nexo_witness_monitor_state_v1; do
  if ! grep -Fq "$schema_id" "$ARTIFACT_FORMAT_DOC"; then
    echo "Artifact format doc is missing schema identifier: $schema_id"
    exit 1
  fi
done
grep -Fq "audit_record_v2" "$ROOT_DIR/src/audit/record.rs" || { echo "src/audit/record.rs missing audit_record_v2"; exit 1; }
grep -Fq "trace_v4" "$ROOT_DIR/src/audit/hash.rs" || { echo "src/audit/hash.rs missing trace_v4"; exit 1; }
grep -Fq "nexo_audit_chain_anchor_v1" "$ROOT_DIR/src/audit/anchor.rs" || { echo "src/audit/anchor.rs missing nexo_audit_chain_anchor_v1"; exit 1; }
grep -Fq "nexo_audit_chain_anchor_rotation_v1" "$ROOT_DIR/src/audit/anchor.rs" || { echo "src/audit/anchor.rs missing nexo_audit_chain_anchor_rotation_v1"; exit 1; }
grep -Fq "nexo_anchor_witness_cosignature_v1" "$ROOT_DIR/src/audit/witness.rs" || { echo "src/audit/witness.rs missing nexo_anchor_witness_cosignature_v1"; exit 1; }
grep -Fq "nexo_anchor_witness_memory_v1" "$ROOT_DIR/src/audit/witness.rs" || { echo "src/audit/witness.rs missing nexo_anchor_witness_memory_v1"; exit 1; }
grep -Fq "audit_record_v2" "$ROOT_DIR/tools/zig/src/verify.zig" || { echo "tools/zig/src/verify.zig missing audit_record_v2"; exit 1; }
grep -Fq "trace_v4" "$ROOT_DIR/tools/zig/src/verify.zig" || { echo "tools/zig/src/verify.zig missing trace_v4"; exit 1; }
grep -Fq "nexo_audit_chain_anchor_v1" "$ROOT_DIR/tools/zig/src/anchor.zig" || { echo "tools/zig/src/anchor.zig missing nexo_audit_chain_anchor_v1"; exit 1; }
grep -Fq "nexo_audit_chain_anchor_rotation_v1" "$ROOT_DIR/tools/zig/src/anchor.zig" || { echo "tools/zig/src/anchor.zig missing nexo_audit_chain_anchor_rotation_v1"; exit 1; }
grep -Fq "nexo_checkpoint_v1" "$ROOT_DIR/src/audit/checkpoint.rs" || { echo "src/audit/checkpoint.rs missing nexo_checkpoint_v1"; exit 1; }
grep -Fq "nexo_spec_vectors_v1" "$ROOT_DIR/fixtures/spec_vectors_v1.json" || { echo "fixtures/spec_vectors_v1.json missing nexo_spec_vectors_v1"; exit 1; }
grep -Fq "nexo_checkpoint_v1" "$ROOT_DIR/tools/zig/src/anchor.zig" || { echo "tools/zig/src/anchor.zig missing nexo_checkpoint_v1"; exit 1; }
grep -Fq "nexo_witness_policy_v1" "$ROOT_DIR/src/audit/witness_policy.rs" || { echo "src/audit/witness_policy.rs missing nexo_witness_policy_v1"; exit 1; }
grep -Fq "nexo_witness_equivocation_v1" "$ROOT_DIR/src/audit/witness_policy.rs" || { echo "src/audit/witness_policy.rs missing nexo_witness_equivocation_v1"; exit 1; }
grep -Fq "nexo_witness_monitor_state_v1" "$ROOT_DIR/src/audit/witness_policy.rs" || { echo "src/audit/witness_policy.rs missing nexo_witness_monitor_state_v1"; exit 1; }
grep -Fq "nexo_witness_policy_v1" "$ROOT_DIR/tools/zig/src/anchor.zig" || { echo "tools/zig/src/anchor.zig missing nexo_witness_policy_v1"; exit 1; }
grep -Fq "nexo_witness_equivocation_v1" "$ROOT_DIR/tools/zig/src/anchor.zig" || { echo "tools/zig/src/anchor.zig missing nexo_witness_equivocation_v1"; exit 1; }
grep -Fq "nexo_witness_monitor_state_v1" "$ROOT_DIR/tools/zig/src/anchor.zig" || { echo "tools/zig/src/anchor.zig missing nexo_witness_monitor_state_v1"; exit 1; }
grep -Fq "nexo_anchor_witness_cosignature_v1" "$ROOT_DIR/tools/zig/src/anchor.zig" || { echo "tools/zig/src/anchor.zig missing nexo_anchor_witness_cosignature_v1"; exit 1; }
grep -Fq "docs/NEXO_ARTIFACT_FORMAT_V1.md" "$README_PATH" || { echo "README.md does not point at docs/NEXO_ARTIFACT_FORMAT_V1.md"; exit 1; }
echo "Artifact format contract consistency check passed."

# ---------------------------------------------------------------------------
# Single source of truth: every fact below has exactly one home, and every
# other appearance is checked against a fresh measurement. Drift is red.
#
#   version        home: Cargo.toml [package] version
#   Rust tests     measured: `cargo test --all-features -- --list`
#   Julia tests    measured: sum of every top-level Test Summary total in
#                  julia/test/runtests.jl (not just the first testset)
#   Zig tests      measured: `cd tools/zig && zig test src/verify.zig`
#   README counters/version line: copies, checked against the above
# ---------------------------------------------------------------------------

# Tool discovery: rustup/juliaup install outside PATH by default. A missing
# PATH entry must not read as drift (it once turned the Julia signature
# contract test red with cargo present on disk). If a tool truly is absent,
# the checks below fail closed with a named message.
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

# --- Version: Cargo.toml is the home ---------------------------------------
cargo_version="$(
  awk '
    /^\[package\]/ { in_package = 1; next }
    /^\[/ { in_package = 0 }
    in_package && /^version[[:space:]]*=/ {
      if (match($0, /"[^"]+"/)) {
        print substr($0, RSTART + 1, RLENGTH - 2)
      }
      exit
    }
  ' "$ROOT_DIR/Cargo.toml"
)"
if [[ -z "$cargo_version" ]]; then
  echo "Could not parse [package] version from Cargo.toml."
  exit 1
fi

readme_version="$(sed -n 's/^- Version: \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p' "$README_PATH" | head -n1)"
if [[ -z "$readme_version" ]]; then
  echo "README version line not found or malformed (expected '- Version: X.Y.Z')."
  exit 1
fi
if [[ "$readme_version" != "$cargo_version" ]]; then
  echo "Version drift: README Version=$readme_version but Cargo.toml version=$cargo_version"
  exit 1
fi

# Every current-version claim in the docs must be the Cargo.toml version.
# CHANGELOG history below the first heading is history, not a current claim,
# so only its first '## vX.Y.Z' heading is checked; everywhere else any
# vX.Y.Z that disagrees is drift and screams here.
changelog_version="$(sed -n 's/^## v\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' "$ROOT_DIR/CHANGELOG.md" | head -n1)"
if [[ "$changelog_version" != "$cargo_version" ]]; then
  echo "Version drift: CHANGELOG.md first heading v$changelog_version but Cargo.toml version=$cargo_version"
  exit 1
fi

version_docs=("$README_PATH" "$ROOT_DIR"/RELEASE_PLAN_*.md "$ROOT_DIR"/NEXO_*.md)
while IFS= read -r doc; do
  version_docs+=("$doc")
done < <(find "$ROOT_DIR/docs" "$ROOT_DIR/examples" -name '*.md' -type f | sort)
version_docs+=("$ROOT_DIR/nexo_ui/README.md")

for doc in "${version_docs[@]}"; do
  [[ -f "$doc" ]] || continue
  while IFS= read -r found; do
    if [[ "$found" != "v$cargo_version" ]]; then
      echo "Version drift: $doc claims $found but Cargo.toml version=$cargo_version"
      exit 1
    fi
  done < <(grep -oE '\bv[0-9]+\.[0-9]+\.[0-9]+\b' "$doc" | sort -u)
done

# The release plan filename carries the version too; it must agree.
for plan in "$ROOT_DIR"/RELEASE_PLAN_v*.md; do
  [[ -e "$plan" ]] || continue
  if [[ "$(basename "$plan")" != "RELEASE_PLAN_v$cargo_version.md" ]]; then
    echo "Version drift: $(basename "$plan") but Cargo.toml version=$cargo_version (expected RELEASE_PLAN_v$cargo_version.md)"
    exit 1
  fi
done
echo "Version consistency check passed (Cargo.toml version=$cargo_version)."

# --- Test counters: measured, never copied ---------------------------------
readme_rust="$(sed -n 's/^- Rust tests: \([0-9][0-9]*\)$/\1/p' "$README_PATH" | head -n1)"
readme_julia="$(sed -n 's/^- Julia tests: \([0-9][0-9]*\)$/\1/p' "$README_PATH" | head -n1)"
readme_zig="$(sed -n 's/^- Zig tests: \([0-9][0-9]*\)$/\1/p' "$README_PATH" | head -n1)"
readme_total="$(sed -n 's/^- Total tests: \([0-9][0-9]*\)$/\1/p' "$README_PATH" | head -n1)"

if [[ -z "$readme_rust" || -z "$readme_julia" || -z "$readme_zig" || -z "$readme_total" ]]; then
  echo "README test counters not found or malformed."
  exit 1
fi

if ! grep -Eq "^[[:space:]]*-[[:space:]]*BLAKE3 \+ SHAKE256" "$README_PATH"; then
  echo "README tech stack hash line is missing or outdated."
  exit 1
fi

if grep -Eq "^[[:space:]]*-[[:space:]]*BLAKE3 \+ SHA3-256" "$README_PATH"; then
  echo "README still contains deprecated runtime tech stack line with SHA3-256."
  exit 1
fi

for tool in cargo julia zig; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool command not found; cannot measure test counters. Refusing to guess."
    exit 1
  fi
done

# Rust: count what the compiler actually lists with every feature on, so
# cfg-gated tests in src/ and tests/ are all measured, none double-counted.
if ! rust_list="$(cd "$ROOT_DIR" && cargo test --all-features -- --list 2>/tmp/nexo-cargo-list.err)"; then
  echo "cargo test --all-features -- --list failed:"
  cat /tmp/nexo-cargo-list.err
  exit 1
fi
actual_rust="$(printf '%s\n' "$rust_list" | grep -c ': test$' | tr -d ' ')"

# Julia: run the canonical entrypoint and sum EVERY top-level summary total.
# Parsing only the first testset (PLCA) undercounted the suite for a long
# time; a summary line is '<name> | <pass> [<fail>] <total> <time>s'.
if ! julia_output="$(cd "$ROOT_DIR" && julia --project=./julia julia/test/runtests.jl 2>&1)"; then
  echo "Julia test suite failed (julia/test/runtests.jl):"
  printf '%s\n' "$julia_output"
  exit 1
fi
julia_summaries="$(
  printf '%s\n' "$julia_output" \
    | awk '/\|[[:space:]]*[0-9]+([[:space:]]+[0-9]+)*[[:space:]]+[0-9.]+s[[:space:]]*$/ { print $(NF-1) }'
)"
if [[ -z "$julia_summaries" ]]; then
  echo "Could not parse any Julia Test Summary total from julia/test/runtests.jl output."
  printf '%s\n' "$julia_output"
  exit 1
fi
actual_julia="$(printf '%s\n' "$julia_summaries" | awk '{ sum += $1 } END { print sum }')"
julia_testsets="$(printf '%s\n' "$julia_summaries" | wc -l | tr -d ' ')"

# Zig: run the verifier tests and read the runner's own total.
if ! zig_output="$(cd "$ROOT_DIR/tools/zig" && zig test src/verify.zig 2>&1)"; then
  echo "Zig verifier tests failed (cd tools/zig && zig test src/verify.zig):"
  printf '%s\n' "$zig_output"
  exit 1
fi
actual_zig="$(
  printf '%s\n' "$zig_output" \
    | sed -n 's/^All \([0-9][0-9]*\) tests passed\.$/\1/p' \
    | tail -n1
)"
if [[ -z "$actual_zig" ]]; then
  echo "Could not parse Zig test total from zig test output."
  printf '%s\n' "$zig_output"
  exit 1
fi

actual_total=$((actual_rust + actual_julia + actual_zig))

echo "README counters: rust=$readme_rust julia=$readme_julia zig=$readme_zig total=$readme_total"
echo "Actual counters: rust=$actual_rust julia=$actual_julia ($julia_testsets testsets) zig=$actual_zig total=$actual_total"

if [[ "$readme_rust" != "$actual_rust" ]]; then
  echo "Mismatch: README Rust tests=$readme_rust but actual=$actual_rust"
  exit 1
fi
if [[ "$readme_julia" != "$actual_julia" ]]; then
  echo "Mismatch: README Julia tests=$readme_julia but actual=$actual_julia"
  exit 1
fi
if [[ "$readme_zig" != "$actual_zig" ]]; then
  echo "Mismatch: README Zig tests=$readme_zig but actual=$actual_zig"
  exit 1
fi
if [[ "$readme_total" != "$actual_total" ]]; then
  echo "Mismatch: README Total tests=$readme_total but actual=$actual_total"
  exit 1
fi

# Offline-audit appendix counters are copies of the README counters
# (single home: measured above); drift between appendix and README
# is red, so headline numbers cannot rot in the appendix alone.
AUDIT_APPENDIX="$ROOT_DIR/docs/NEXO_AUDITORIA_OFFLINE.md"
STREET_RECEIPT_DOC="$ROOT_DIR/docs/NEXO_RECIBO_DE_RUA.md"
for doc in "$AUDIT_APPENDIX" "$STREET_RECEIPT_DOC"; do
  [[ -f "$doc" ]] || { echo "Missing doc: $doc"; exit 1; }
done
for pair in "Rust tests:$readme_rust" "Julia tests:$readme_julia" "Zig tests:$readme_zig" "Total tests:$readme_total"; do
  label="${pair%%:*}"
  expected="${pair##*:}"
  appendix_value="$(sed -n "s/^- $label: \\([0-9][0-9]*\\)$/\\1/p" "$AUDIT_APPENDIX" | head -n1)"
  if [[ "$appendix_value" != "$expected" ]]; then
    echo "Appendix counter drift: $label appendix=$appendix_value README=$expected"
    exit 1
  fi
done
# Street receipt contract must not rot: schema id in guide and script,
# and both one-command scripts present.
grep -Fq "nexo_street_receipt_v1" "$STREET_RECEIPT_DOC" || { echo "Street receipt doc missing nexo_street_receipt_v1"; exit 1; }
grep -Fq "nexo_street_receipt_v1" "$ROOT_DIR/scripts/street_receipt.sh" || { echo "scripts/street_receipt.sh missing nexo_street_receipt_v1"; exit 1; }
[[ -f "$ROOT_DIR/scripts/audit_offline.sh" ]] || { echo "scripts/audit_offline.sh missing"; exit 1; }
echo "Offline audit appendix + street receipt consistency check passed."

# Witness-without-a-toll page must not rot: README cover links it, the
# page keeps the zero declared, names allegations as allegations with
# no court decision reported, and carries its primary source. A cover
# that inflates social independence is red here, not in review.
TOLL_DOC="$ROOT_DIR/docs/NEXO_TESTEMUNHA_SEM_PEDAGIO.md"
[[ -f "$TOLL_DOC" ]] || { echo "Missing doc: $TOLL_DOC"; exit 1; }
grep -Fq "docs/NEXO_TESTEMUNHA_SEM_PEDAGIO.md" "$README_PATH" || { echo "README.md does not point at docs/NEXO_TESTEMUNHA_SEM_PEDAGIO.md"; exit 1; }
grep -Fq "0 testemunhas independentes reais" "$TOLL_DOC" || { echo "Toll doc missing declared zero of independent witnesses"; exit 1; }
grep -Fq "nenhuma decisão da corte foi relatada" "$TOLL_DOC" || { echo "Toll doc missing allegations/no-decision limit"; exit 1; }
grep -Fq "https://riag.ri.gov/press-releases/attorney-general-neronha-bipartisan-coalition-sue-ai-companies-seeking-independent" "$TOLL_DOC" || { echo "Toll doc missing primary source URL"; exit 1; }
echo "Witness-without-a-toll consistency check passed."

# Living map of the remaining 35% must not rot into inflation: README
# links it, the map keeps the two columns unsummed, the declared zero,
# and the 5 + 10 + 10 + 10 split with proof criteria per part.
MAP_DOC="$ROOT_DIR/docs/NEXO_MAPA_35_FINAL.md"
[[ -f "$MAP_DOC" ]] || { echo "Missing doc: $MAP_DOC"; exit 1; }
grep -Fq "docs/NEXO_MAPA_35_FINAL.md" "$README_PATH" || { echo "README.md does not point at docs/NEXO_MAPA_35_FINAL.md"; exit 1; }
grep -Fq "0 testemunhas independentes reais" "$MAP_DOC" || { echo "Map doc missing declared zero of independent witnesses"; exit 1; }
grep -Fq "Duas colunas, nunca somadas" "$MAP_DOC" || { echo "Map doc missing two-columns-never-summed rule"; exit 1; }
grep -Fq "5 + 10 + 10 + 10" "$MAP_DOC" || { echo "Map doc missing 5 + 10 + 10 + 10 split"; exit 1; }
for part in "Parte 1 — 5%" "Parte 2 — 10%" "Parte 3 — 10%" "Parte 4 — 10%"; do
  grep -Fq "$part" "$MAP_DOC" || { echo "Map doc missing $part"; exit 1; }
done
echo "Living-map 35% consistency check passed."

# Verifiable-accounting page must not rot into overclaim: README links
# it, the page keeps the declared zero, the schema id shared with the
# script, and the completeness/legal non-claims. A close that claims
# to replace the law is red here, not in review.
ACCOUNTING_DOC="$ROOT_DIR/docs/NEXO_CONTABILIDADE_VERIFICAVEL.md"
[[ -f "$ACCOUNTING_DOC" ]] || { echo "Missing doc: $ACCOUNTING_DOC"; exit 1; }
grep -Fq "docs/NEXO_CONTABILIDADE_VERIFICAVEL.md" "$README_PATH" || { echo "README.md does not point at docs/NEXO_CONTABILIDADE_VERIFICAVEL.md"; exit 1; }
grep -Fq "0 testemunhas independentes reais" "$ACCOUNTING_DOC" || { echo "Accounting doc missing declared zero of independent witnesses"; exit 1; }
grep -Fq "nexo_accounting_close_v1" "$ACCOUNTING_DOC" || { echo "Accounting doc missing nexo_accounting_close_v1"; exit 1; }
grep -Fq "nexo_accounting_close_v1" "$ROOT_DIR/scripts/accounting_close.sh" || { echo "scripts/accounting_close.sh missing nexo_accounting_close_v1"; exit 1; }
grep -Fq "Completude" "$ACCOUNTING_DOC" || { echo "Accounting doc missing completeness non-claim"; exit 1; }
grep -Fq "não substitui lei" "$ACCOUNTING_DOC" || { echo "Accounting doc missing does-not-replace-the-law limit"; exit 1; }
echo "Verifiable-accounting consistency check passed."

# Independence cover must not rot into inflation: README links it,
# the page keeps the declared zero, first/last arrivals without
# authority, the omission limit, and the creator-free experiment
# as design, not fact. A cover claiming social independence is
# red here, not in review.
INDEPENDENCE_DOC="$ROOT_DIR/docs/NEXO_INDEPENDENCIA.md"
[[ -f "$INDEPENDENCE_DOC" ]] || { echo "Missing doc: $INDEPENDENCE_DOC"; exit 1; }
grep -Fq "docs/NEXO_INDEPENDENCIA.md" "$README_PATH" || { echo "README.md does not point at docs/NEXO_INDEPENDENCIA.md"; exit 1; }
grep -Fq "0 testemunhas independentes reais" "$INDEPENDENCE_DOC" || { echo "Independence doc missing declared zero of independent witnesses"; exit 1; }
grep -Fq "Reconhecimento não é" "$INDEPENDENCE_DOC" || { echo "Independence doc missing recognition-is-not-authority rule"; exit 1; }
grep -Fq "limite da omissão" "$INDEPENDENCE_DOC" || { echo "Independence doc missing omission limit"; exit 1; }
grep -Fq "desenho, não fato" "$INDEPENDENCE_DOC" || { echo "Independence doc missing experiment-as-design limit"; exit 1; }
echo "Independence-cover consistency check passed."

# Official-birth page must not rot into a birth announcement: README
# links it, the page keeps the declared zero, the falsifiable
# criterion, the rehearsal-is-not-crossing limit, and the schema id
# shared with the experiment script. A rehearsal claiming adoption
# is red here, not in review.
BIRTH_DOC="$ROOT_DIR/docs/NEXO_NASCIMENTO_OFICIAL.md"
[[ -f "$BIRTH_DOC" ]] || { echo "Missing doc: $BIRTH_DOC"; exit 1; }
grep -Fq "docs/NEXO_NASCIMENTO_OFICIAL.md" "$README_PATH" || { echo "README.md does not point at docs/NEXO_NASCIMENTO_OFICIAL.md"; exit 1; }
grep -Fq "0 testemunhas independentes reais" "$BIRTH_DOC" || { echo "Birth doc missing declared zero of independent witnesses"; exit 1; }
grep -Fq "Critério de nascimento (falsificável)" "$BIRTH_DOC" || { echo "Birth doc missing falsifiable birth criterion"; exit 1; }
grep -Fq "não conta como travessia" "$BIRTH_DOC" || { echo "Birth doc missing rehearsal-is-not-crossing limit"; exit 1; }
grep -Fq "nexo_creator_absent_experiment_v1" "$BIRTH_DOC" || { echo "Birth doc missing nexo_creator_absent_experiment_v1"; exit 1; }
grep -Fq "nexo_creator_absent_experiment_v1" "$ROOT_DIR/scripts/creator_absent_experiment.sh" || { echo "scripts/creator_absent_experiment.sh missing nexo_creator_absent_experiment_v1"; exit 1; }
echo "Official-birth consistency check passed."

echo "README consistency check passed."
