#!/usr/bin/env bash
set -euo pipefail

# Evidence pack proof: automated tests and offline verification only.
# There are no demo scripts; every step below is the same proof CI runs.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/nexo-evidence-pack-v1-XXXXXX)"

require_cmd() {
  local name="$1"
  if ! command -v "${name}" >/dev/null 2>&1; then
    echo "evidence_pack_quick_v1: missing required command: ${name}" >&2
    exit 1
  fi
}

require_cmd bash
require_cmd cargo
require_cmd python3
require_cmd zig

cd "${ROOT_DIR}"

PROOF_LOG="${WORK_DIR}/automated_proofs.log"
INSPECT_LOG="${WORK_DIR}/inspect.log"
ZIG_VERIFY_LOG="${WORK_DIR}/zig_verify.log"
TAMPER_LOG="${WORK_DIR}/tamper.log"
CHAIN_LOG="${WORK_DIR}/record_chain.log"

echo "evidence_pack_quick_v1: work_dir=${WORK_DIR}"
echo "evidence_pack_quick_v1: running automated decision/audit proofs..."
{
  cargo test -q evaluate_success_persists_audit_record_with_chain_fields
  cargo test -q aml_trace_contract_flagged
} 2>&1 | tee "${PROOF_LOG}"

echo "evidence_pack_quick_v1: inspecting fixture artifact..."
bash scripts/inspect_audit_artifact.sh fixtures/audit_sample.jsonl | tee "${INSPECT_LOG}"

echo "evidence_pack_quick_v1: zig offline verification..."
(cd tools/zig && zig build run -- verify ../../fixtures/audit_sample.jsonl) | tee "${ZIG_VERIFY_LOG}"

echo "evidence_pack_quick_v1: tampering proof (tampered copy must be rejected)..."
TAMPERED="${WORK_DIR}/tampered.jsonl"
python3 - "${TAMPERED}" <<'PY'
import json, sys
line = open("fixtures/audit_sample.jsonl").readline()
obj = json.loads(line)
obj["trace"] = ["Approved"]
open(sys.argv[1], "w").write(json.dumps(obj) + "\n")
PY
if (cd tools/zig && zig build run -- verify "${TAMPERED}") >"${TAMPER_LOG}" 2>&1; then
  echo "evidence_pack_quick_v1: tampered artifact was accepted; proof failed" >&2
  cat "${TAMPER_LOG}" >&2
  exit 1
fi
echo "tampered artifact rejected as expected" | tee -a "${TAMPER_LOG}"

echo "evidence_pack_quick_v1: record-chain proof..."
(cd tools/zig && zig build run -- verify --require-chain ../../fixtures/audit_chain_sample.jsonl) | tee "${CHAIN_LOG}"

echo
echo "evidence_pack_quick_v1: ok"
echo "work_dir=${WORK_DIR}"
echo "logs:"
echo "  proofs=${PROOF_LOG}"
echo "  inspect=${INSPECT_LOG}"
echo "  zig_verify=${ZIG_VERIFY_LOG}"
echo "  tamper=${TAMPER_LOG}"
echo "  chain=${CHAIN_LOG}"
