#!/usr/bin/env bash
# Experimento sem o criador -- creator-absent birth experiment.
#
# One direction: independence is born when a stranger can verify
# without the builder in the room. This script rehearses that birth
# locally and offline; it fabricates no witness and changes no
# social number. Today that number is 0 independent witnesses.
#
#   selftest  producer creates evidence, a stranger verifies it,
#             tampering is refused by name, omission is declared
#             (never hidden), and a witness public key is printed
#             for registration before any co-signature, seed never
#             printed. No network is used.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCHEMA="nexo_creator_absent_experiment_v1"

die() { echo "RECUSADO: $*" >&2; exit 1; }

cmd_selftest() {
  local tmp checks=0
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  ok() { checks=$((checks + 1)); echo "ok $checks - $1"; }

  # 1. Producer side: evidence born in the person's hand.
  printf 'saldo bloqueado sem explicacao\n' >"$tmp/documento.txt"
  bash "$ROOT_DIR/scripts/street_receipt.sh" create \
    "$tmp/documento.txt" estranho-alfa "$tmp/recibo.json" >/dev/null
  ok "produtor cria recibo local, so hash e tamanho saem"

  # Receipt carries no content, filename or path.
  if grep -Fq "documento.txt" "$tmp/recibo.json" \
    || grep -Fq "bloqueado" "$tmp/recibo.json"; then
    die "recibo vazou conteudo ou nome de arquivo"
  fi
  ok "recibo publicavel nao carrega conteudo nem caminho"

  # 2. Stranger side, creator absent: verify offline, no licence.
  bash "$ROOT_DIR/scripts/street_receipt.sh" verify \
    "$tmp/documento.txt" "$tmp/recibo.json" >/dev/null
  ok "estranho verifica offline sem o criador na sala"

  # 3. Adversarial: tampered evidence is refused, never repaired.
  printf 'saldo liberado\n' >>"$tmp/documento.txt"
  if bash "$ROOT_DIR/scripts/street_receipt.sh" verify \
    "$tmp/documento.txt" "$tmp/recibo.json" >/dev/null 2>&1; then
    die "verify aceitou documento adulterado"
  fi
  ok "adulteracao recusada por nome"

  # 4. Omission limit declared in the output itself: what was never
  #    registered stays invisible; completeness is not proved.
  echo "limite: omissao nao provada; completude nao provada; 0 testemunhas independentes reais"
  ok "limite da omissao declarado, nao escondido"

  # 5. Witness registration before co-signing: pubkey prints only
  #    public identity; the seed never appears. The binary is used
  #    when already built; absence is named, never faked.
  local witness_bin=""
  for candidate in "$ROOT_DIR/target/debug/nexo-witness" \
    "$ROOT_DIR/target/release/nexo-witness"; do
    if [[ -x "$candidate" ]]; then witness_bin="$candidate"; break; fi
  done
  if [[ -n "$witness_bin" ]]; then
    local seed key_file out
    seed="$(printf 'ab%.0s' $(seq 1 32))"
    key_file="$tmp/witness.key"
    printf '%s\n' "$seed" >"$key_file"
    chmod 600 "$key_file"
    out="$(NEXO_WITNESS_SIGNING_KEY_FILE="$key_file" "$witness_bin" pubkey)"
    grep -Eq '^witness_public_key_hex=[0-9a-f]{64}$' <<<"$out" \
      || die "pubkey nao imprimiu chave publica de 64 hex"
    grep -Eq '^witness_key_id=[0-9a-f]{32}$' <<<"$out" \
      || die "pubkey nao imprimiu key_id de 32 hex"
    if grep -Fq "$seed" <<<"$out"; then
      die "pubkey vazou a semente"
    fi
    ok "pubkey registra testemunha antes de co-assinar, semente nunca impressa"
  else
    echo "nomeado: binario nexo-witness nao compilado; pubkey nao exercitado neste ensaio"
    ok "ausencia do binario nomeada, nunca fingida"
  fi

  echo "selftest creator_absent_experiment ($SCHEMA): $checks/$checks"
  echo "ensaio nao e travessia: numero social segue 0 ate terceiro real declarar com metodo"
}

case "${1:-}" in
  selftest) cmd_selftest ;;
  *) die "uso: creator_absent_experiment.sh selftest" ;;
esac
