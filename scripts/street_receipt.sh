#!/usr/bin/env bash
# Recibo de Existencia e Integridade (REI) -- street receipt.
#
# Language of the street: "Tirei um print do bloqueio, calculei um
# codigo unico desse print na minha maquina, e registrei esse codigo
# com data e hora. O print fica comigo; so o codigo e publico.
# Qualquer pessoa confere que o print existia naquele dia e que
# ninguem mexeu nele depois."
#
# What this script does, and only this:
#   create  hash a local file (SHA-256, computed here, file never
#           leaves the machine) and write a publishable receipt
#           (nexo_street_receipt_v1) carrying pseudonym + hash + size.
#           No filename, no path, no content, no claimed date.
#   anchor  stamp the hash-only sidecar with OpenTimestamps (`ots`),
#           if installed. Only the hash leaves the machine. Without
#           `ots` this refuses by name and changes nothing: a pending
#           anchor is never dressed as an anchored one.
#   verify  recompute the hash of the original file a third party was
#           shown and compare with the receipt. With an .ots proof it
#           also asks `ots` to check the anchored date. Integrity
#           verified is not existence-date verified; the output says
#           which one passed.
#   selftest  create/verify/tamper/refusal checks in a temp dir.
#
# The receipt proves existence and integrity of a file. It does not
# prove the decision in the file was unjust, does not unblock an
# account, and does not make its holder an independent witness.
# That number changes only when an independent third party verifies
# and says so in public. Today that number is 0.
set -euo pipefail

SCHEMA="nexo_street_receipt_v1"

die() { echo "RECUSADO: $*" >&2; exit 1; }

sha256_of() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "$file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -- "$file" | awk '{print $NF}'
  else
    die "nenhuma ferramenta de SHA-256 encontrada (sha256sum, shasum ou openssl)"
  fi
}

file_size() {
  # Portable byte count without trusting platform stat flags.
  wc -c < "$1" | tr -d ' '
}

valid_pseudonym() {
  [[ "$1" =~ ^[a-z0-9][a-z0-9_-]{2,63}$ ]]
}

# Strict field readers: the receipt is a small fixed-shape document.
# Anything that does not parse exactly refuses, never guesses.
receipt_field_str() {
  local file="$1" key="$2" value
  value="$(sed -n "s/^[[:space:]]*\"$key\": \"\\([^\"]*\\)\",\\{0,1\\}$/\\1/p" "$file" | head -n1)"
  [[ -n "$value" ]] || die "recibo sem campo legivel: $key"
  printf '%s' "$value"
}

receipt_field_num() {
  local file="$1" key="$2" value
  value="$(sed -n "s/^[[:space:]]*\"$key\": \\([0-9][0-9]*\\),\\{0,1\\}$/\\1/p" "$file" | head -n1)"
  [[ -n "$value" ]] || die "recibo sem campo numerico legivel: $key"
  printf '%s' "$value"
}

cmd_create() {
  local original="${1:-}" pseudonym="${2:-}" receipt="${3:-}"
  [[ -n "$original" && -n "$pseudonym" && -n "$receipt" ]] \
    || die "uso: street_receipt.sh create <arquivo> <pseudonimo> <recibo.json>"
  [[ -f "$original" ]] || die "arquivo nao encontrado: $original"
  [[ -s "$original" ]] || die "arquivo vazio nao prova nada: $original"
  valid_pseudonym "$pseudonym" \
    || die "pseudonimo invalido (3-64 chars, minusculas, numeros, - ou _; nunca seu nome real): $pseudonym"
  [[ ! -e "$receipt" ]] || die "recibo ja existe, nao sobrescrevo: $receipt"

  local hash size
  hash="$(sha256_of "$original")"
  [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || die "hash calculado fora do formato SHA-256"
  size="$(file_size "$original")"

  # Publishable receipt: pseudonym + hash + size only. No filename,
  # no path, no content, no self-claimed date (the anchor is the date).
  cat > "$receipt" <<EOF
{
  "schema": "$SCHEMA",
  "pseudonym": "$pseudonym",
  "hash_algorithm": "sha256",
  "file_sha256": "$hash",
  "file_size_bytes": $size,
  "anchor": {
    "status": "pending",
    "method": "opentimestamps",
    "proof_file": null
  },
  "proves": "this exact file existed and was not altered after the anchored date",
  "does_not_prove": "that the decision in the file was unjust, or who the pseudonym is"
}
EOF
  # Hash-only sidecar: this, and only this, is what gets anchored.
  printf '%s\n' "$hash" > "$receipt.hash.txt"

  echo "Recibo criado: $receipt"
  echo "Codigo do arquivo (SHA-256): $hash"
  echo "O arquivo original NAO saiu da sua maquina. Guarde ele e o recibo juntos."
  echo "Proximo passo: bash scripts/street_receipt.sh anchor $receipt"
}

cmd_anchor() {
  local receipt="${1:-}"
  [[ -n "$receipt" && -f "$receipt" ]] || die "uso: street_receipt.sh anchor <recibo.json>"
  local schema hash sidecar
  schema="$(receipt_field_str "$receipt" schema)"
  [[ "$schema" == "$SCHEMA" ]] || die "schema desconhecido no recibo: $schema"
  hash="$(receipt_field_str "$receipt" file_sha256)"
  sidecar="$receipt.hash.txt"
  [[ -f "$sidecar" ]] || die "arquivo de hash ausente: $sidecar (recrie o recibo)"
  [[ "$(tr -d '[:space:]' < "$sidecar")" == "$hash" ]] \
    || die "hash do sidecar nao bate com o recibo; nao ancoro divergencia"

  if ! command -v ots >/dev/null 2>&1; then
    echo "RECUSADO: cliente OpenTimestamps (ots) nao instalado; ancora continua PENDENTE." >&2
    echo "Nada foi enviado e nada mudou. Instale o cliente ots e rode de novo," >&2
    echo "ou entregue recibo + hash a quem possa ancorar. Sem ancora, o recibo" >&2
    echo "prova integridade quando conferido, mas nao prova data de existencia." >&2
    exit 3
  fi
  # Only the hash sidecar is stamped; the calendar servers see a hash
  # of a hash, never the file, never the pseudonym receipt content
  # beyond what the holder chooses to publish.
  ots stamp "$sidecar"
  echo "Ancorado: $sidecar.ots"
  echo "Publique recibo + hash + prova .ots. O arquivo original fica com voce."
}

cmd_verify() {
  local original="${1:-}" receipt="${2:-}" proof="${3:-}"
  [[ -n "$original" && -n "$receipt" ]] \
    || die "uso: street_receipt.sh verify <arquivo_original> <recibo.json> [prova.ots]"
  [[ -f "$original" ]] || die "arquivo original nao encontrado: $original"
  [[ -f "$receipt" ]] || die "recibo nao encontrado: $receipt"

  local schema pseudonym expected_hash expected_size actual_hash actual_size
  schema="$(receipt_field_str "$receipt" schema)"
  [[ "$schema" == "$SCHEMA" ]] || die "schema desconhecido no recibo: $schema"
  pseudonym="$(receipt_field_str "$receipt" pseudonym)"
  valid_pseudonym "$pseudonym" || die "pseudonimo fora do formato no recibo"
  expected_hash="$(receipt_field_str "$receipt" file_sha256)"
  [[ "$expected_hash" =~ ^[0-9a-f]{64}$ ]] || die "file_sha256 fora do formato no recibo"
  expected_size="$(receipt_field_num "$receipt" file_size_bytes)"
  actual_hash="$(sha256_of "$original")"
  actual_size="$(file_size "$original")"

  [[ "$actual_size" == "$expected_size" ]] \
    || die "tamanho diverge (recibo=$expected_size arquivo=$actual_size); nao e o arquivo do recibo"
  [[ "$actual_hash" == "$expected_hash" ]] \
    || die "hash diverge; o arquivo foi alterado ou nao e o arquivo do recibo"

  echo "VERIFICADO (integridade): o arquivo bate com o recibo de $pseudonym."
  echo "SHA-256: $actual_hash"

  if [[ -z "$proof" ]]; then
    echo "ANCORA NAO VERIFICADA: sem prova .ots, a data de existencia nao foi conferida."
    echo "Integridade sim, data nao. Nao declare mais do que isso."
    return 0
  fi

  [[ -f "$proof" ]] || die "prova .ots nao encontrada: $proof"
  local sidecar="${proof%.ots}"
  [[ -f "$sidecar" ]] || die "arquivo de hash da prova ausente: $sidecar"
  [[ "$(tr -d '[:space:]' < "$sidecar")" == "$expected_hash" ]] \
    || die "hash ancorado nao bate com o recibo"
  command -v ots >/dev/null 2>&1 \
    || die "cliente ots ausente; nao consigo conferir a data ancorada"
  ots verify "$proof"
  echo "VERIFICADO (ancora): data de existencia conferida pela prova OpenTimestamps."
}

cmd_selftest() {
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  local checks=0
  ok() { checks=$((checks + 1)); echo "ok $checks - $1"; }

  printf 'bloqueio de conta, corrida cancelada sem explicacao\n' > "$tmp/print-secreto.txt"
  cmd_create "$tmp/print-secreto.txt" "entregador-alfa-2026" "$tmp/recibo.json" >/dev/null
  ok "create escreve recibo"

  if grep -q "print-secreto" "$tmp/recibo.json"; then die "recibo vazou o nome do arquivo"; fi
  if grep -q "bloqueio de conta" "$tmp/recibo.json"; then die "recibo vazou o conteudo"; fi
  ok "recibo nao carrega nome nem conteudo do arquivo"

  cmd_verify "$tmp/print-secreto.txt" "$tmp/recibo.json" >/dev/null
  ok "verify aceita o arquivo original"

  printf 'adulterado\n' >> "$tmp/print-secreto.txt"
  if ( cmd_verify "$tmp/print-secreto.txt" "$tmp/recibo.json" ) >/dev/null 2>&1; then
    die "verify aceitou arquivo adulterado"
  fi
  ok "verify recusa arquivo adulterado"

  if ( cmd_create "$tmp/print-secreto.txt" "Nome Real" "$tmp/outro.json" ) >/dev/null 2>&1; then
    die "create aceitou pseudonimo invalido"
  fi
  ok "create recusa pseudonimo fora do formato"

  if ( cmd_create "$tmp/print-secreto.txt" "entregador-alfa-2026" "$tmp/recibo.json" ) >/dev/null 2>&1; then
    die "create sobrescreveu recibo existente"
  fi
  ok "create nao sobrescreve recibo existente"

  if ! command -v ots >/dev/null 2>&1; then
    local anchor_status=0
    ( cmd_anchor "$tmp/recibo.json" ) >/dev/null 2>&1 || anchor_status=$?
    [[ "$anchor_status" -eq 3 ]] || die "anchor sem ots devia recusar com codigo 3, veio $anchor_status"
    ok "anchor sem ots recusa por nome e nao finge ancora"
  fi

  echo "street_receipt selftest: $checks/$checks checks passed"
}

case "${1:-}" in
  create) shift; cmd_create "$@" ;;
  anchor) shift; cmd_anchor "$@" ;;
  verify) shift; cmd_verify "$@" ;;
  selftest) cmd_selftest ;;
  *)
    echo "uso: bash scripts/street_receipt.sh {create|anchor|verify|selftest} ..." >&2
    echo "guia: docs/NEXO_RECIBO_DE_RUA.md" >&2
    exit 2
    ;;
esac
