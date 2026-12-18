#!/usr/bin/env bash
# Contabilidade verificavel sem fiador obrigatorio (nexo_accounting_close_v1).
#
# Inspirado na liberdade do Bitcoin -- prova nao pede licenca a banco
# nem a governo -- sem moeda, sem especulacao e sem pedágio: qualquer
# terceiro recomputa o fechamento de um periodo a partir dos
# lancamentos canonicos e confere, centavo a centavo, sem confiar em
# quem lancou. O contador repetitivo (lancar, conferir, reconciliar,
# somar) vira regra deterministica; o julgamento humano em regra
# ambigua continua humano, nomeado como excecao com referencia.
#
# Entrada: arquivo texto, uma linha por perna de lancamento, campos
# separados por |, sem espacos:
#   data|id|conta|debito_centavos|credito_centavos|doc_sha256|regra|excecao
#   data     AAAA-MM-DD, dentro do periodo fechado (AAAA-MM)
#   id       identificador do lancamento (as pernas compartilham)
#   conta    [a-z0-9][a-z0-9_.-]*
#   valores  inteiros >= 0 em centavos; exatamente um lado > 0
#   doc      SHA-256 (64 hex) do documento que sustenta a perna;
#            o documento fica com o dono, so o hash entra
#   regra    regra deterministica aplicada, ou EXCECAO
#   excecao  "-" para regra normal; referencia [a-z0-9_-]+ para
#            EXCECAO (o julgamento humano assinado fora daqui;
#            este script prova a referencia, nao a assinatura)
#
# Regras do fechamento (recusa por nome, nunca conserta em silencio):
#   - cada lancamento fecha debito == credito (partida dobrada)
#   - sem perna duplicada (id+conta+lado), sem valor negativo/float
#   - excecao sem referencia recusa; regra normal com referencia recusa
#   - ordem canonica LC_ALL=C; cadeia de hash sobre as linhas
#
# O que NAO prova: completude (lancamento omitido inteiro nao aparece
# aqui), verdade do documento, intencao, nem conformidade com a lei.
# Fechamento recomputavel extingue o erro escondido dentro do que foi
# apresentado; nao substitui lei, fisco nem responsabilidade humana.
# Testemunhas independentes reais hoje: 0.
set -euo pipefail

SCHEMA="nexo_accounting_close_v1"

die() { echo "RECUSADO: $*" >&2; exit 1; }

sha256_text() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
  else
    die "nenhuma ferramenta de SHA-256 encontrada"
  fi
}

# compute_close <entries> <period> -> prints key=value lines:
# legs, entries, debit_cents, credit_cents, exceptions, chain_sha256,
# balances_sha256 (hash of canonical "conta=liquido" lines)
compute_close() {
  local entries="$1" period="$2"
  [[ "$period" =~ ^[0-9]{4}-(0[1-9]|1[0-2])$ ]] \
    || die "periodo invalido (AAAA-MM): $period"
  [[ -f "$entries" && -s "$entries" ]] || die "lancamentos ausentes ou vazios: $entries"

  local sorted
  sorted="$(LC_ALL=C sort -- "$entries")"
  # Duplicate exact lines are refused: same leg presented twice is
  # either error or inflation, never silently deduplicated.
  if [[ "$(printf '%s\n' "$sorted" | uniq -d | wc -l | tr -d ' ')" != "0" ]]; then
    die "linha duplicada nos lancamentos; duplicata nao conta nem some"
  fi

  local legs=0 exceptions=0 debit_total=0 credit_total=0
  local chain="nexo_accounting_close_v1:$period"
  local -A entry_debit=() entry_credit=() balance=() seen_leg=()
  local line date id account debit credit doc rule exception extra
  while IFS='|' read -r date id account debit credit doc rule exception extra; do
    [[ -z "${extra:-}" ]] || die "linha com campos demais: $date|$id|$account"
    [[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "data invalida: $date"
    [[ "${date:0:7}" == "$period" ]] || die "lancamento fora do periodo $period: $date ($id)"
    [[ "$id" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "id invalido: $id"
    [[ "$account" =~ ^[a-z0-9][a-z0-9_.-]*$ ]] || die "conta invalida: $account"
    [[ "$debit" =~ ^[0-9]+$ && "$credit" =~ ^[0-9]+$ ]] \
      || die "valor nao inteiro em centavos: $id $debit/$credit"
    if (( debit > 0 && credit > 0 )) || (( debit == 0 && credit == 0 )); then
      die "perna com dois lados ou nenhum lado: $id $account"
    fi
    [[ "$doc" =~ ^[0-9a-f]{64}$ ]] || die "doc_sha256 fora do formato: $id $account"
    [[ "$rule" =~ ^[A-Z][A-Z0-9_]*$ ]] || die "regra invalida: $rule"
    if [[ "$rule" == "EXCECAO" ]]; then
      [[ "$exception" =~ ^[a-z0-9][a-z0-9_-]*$ ]] \
        || die "excecao sem referencia nomeada: $id $account"
      exceptions=$((exceptions + 1))
    else
      [[ "$exception" == "-" ]] \
        || die "regra normal com referencia de excecao: $id $account"
    fi
    local side="D"; (( credit > 0 )) && side="C"
    local leg_key="$id|$account|$side"
    [[ -z "${seen_leg[$leg_key]:-}" ]] || die "perna duplicada: $leg_key"
    seen_leg[$leg_key]=1

    legs=$((legs + 1))
    debit_total=$((debit_total + debit))
    credit_total=$((credit_total + credit))
    entry_debit[$id]=$(( ${entry_debit[$id]:-0} + debit ))
    entry_credit[$id]=$(( ${entry_credit[$id]:-0} + credit ))
    balance[$account]=$(( ${balance[$account]:-0} + debit - credit ))
    line="$date|$id|$account|$debit|$credit|$doc|$rule|$exception"
    chain="$(sha256_text "$chain|$line")"
  done <<< "$sorted"

  local entry_count=0 id_key
  for id_key in "${!entry_debit[@]}"; do
    entry_count=$((entry_count + 1))
    [[ "${entry_debit[$id_key]}" == "${entry_credit[$id_key]:-0}" ]] \
      || die "lancamento nao fecha debito=credito: $id_key (${entry_debit[$id_key]} != ${entry_credit[$id_key]:-0})"
  done
  [[ "$debit_total" == "$credit_total" ]] \
    || die "periodo nao fecha: debito $debit_total != credito $credit_total"

  local balances_canonical="" account_key
  while IFS= read -r account_key; do
    balances_canonical+="$account_key=${balance[$account_key]}"$'\n'
  done < <(printf '%s\n' "${!balance[@]}" | LC_ALL=C sort)

  printf 'legs=%s\n' "$legs"
  printf 'entries=%s\n' "$entry_count"
  printf 'debit_cents=%s\n' "$debit_total"
  printf 'credit_cents=%s\n' "$credit_total"
  printf 'exceptions=%s\n' "$exceptions"
  printf 'chain_sha256=%s\n' "$chain"
  printf 'balances_sha256=%s\n' "$(sha256_text "$balances_canonical")"
  printf 'balances_begin\n%sbalances_end\n' "$balances_canonical"
}

field() { # field <key=value text> <key>
  printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -n1
}

cmd_close() {
  local entries="${1:-}" period="${2:-}" out="${3:-}"
  [[ -n "$entries" && -n "$period" && -n "$out" ]] \
    || die "uso: accounting_close.sh close <lancamentos.txt> <AAAA-MM> <fechamento.json>"
  [[ ! -e "$out" ]] || die "fechamento ja existe, nao sobrescrevo: $out"
  local computed
  computed="$(compute_close "$entries" "$period")" || die "fechamento recusado acima; nada foi escrito"
  cat > "$out" <<EOF
{
  "schema": "$SCHEMA",
  "period": "$period",
  "legs": $(field "$computed" legs),
  "entries": $(field "$computed" entries),
  "debit_cents": $(field "$computed" debit_cents),
  "credit_cents": $(field "$computed" credit_cents),
  "exceptions": $(field "$computed" exceptions),
  "chain_sha256": "$(field "$computed" chain_sha256)",
  "balances_sha256": "$(field "$computed" balances_sha256)",
  "proves": "these presented entries balance, follow the named rules or named exceptions, and recompute to this exact close",
  "does_not_prove": "completeness, document truth, intent, or legal/tax compliance"
}
EOF
  echo "Fechamento criado: $out"
  echo "Periodo $period: $(field "$computed" entries) lancamentos, debito=credito=$(field "$computed" debit_cents) centavos, excecoes nomeadas: $(field "$computed" exceptions)"
  echo "Cadeia: $(field "$computed" chain_sha256)"
  echo "Qualquer terceiro recomputa: bash scripts/accounting_close.sh verify <lancamentos.txt> $out"
}

json_str() { sed -n "s/^[[:space:]]*\"$2\": \"\\([^\"]*\\)\",\\{0,1\\}$/\\1/p" "$1" | head -n1; }
json_num() { sed -n "s/^[[:space:]]*\"$2\": \\([0-9][0-9]*\\),\\{0,1\\}$/\\1/p" "$1" | head -n1; }

cmd_verify() {
  local entries="${1:-}" close_file="${2:-}"
  [[ -n "$entries" && -n "$close_file" && -f "$close_file" ]] \
    || die "uso: accounting_close.sh verify <lancamentos.txt> <fechamento.json>"
  local schema period computed key expected actual
  schema="$(json_str "$close_file" schema)"
  [[ "$schema" == "$SCHEMA" ]] || die "schema desconhecido no fechamento: $schema"
  period="$(json_str "$close_file" period)"
  computed="$(compute_close "$entries" "$period")" || die "fechamento recusado acima; nada foi escrito"
  for key in legs entries debit_cents credit_cents exceptions; do
    expected="$(json_num "$close_file" "$key")"
    actual="$(field "$computed" "$key")"
    [[ "$expected" == "$actual" ]] \
      || die "$key diverge (fechamento=$expected recomputado=$actual); nao e o fechamento destes lancamentos"
  done
  for key in chain_sha256 balances_sha256; do
    expected="$(json_str "$close_file" "$key")"
    actual="$(field "$computed" "$key")"
    [[ "$expected" == "$actual" ]] \
      || die "$key diverge; lancamento alterado, omitido ou acrescentado depois do fechamento"
  done
  echo "VERIFICADO: fechamento $period recomputa centavo a centavo a partir dos lancamentos apresentados."
  echo "Debito=credito=$(field "$computed" debit_cents) centavos em $(field "$computed" entries) lancamentos; excecoes nomeadas: $(field "$computed" exceptions)."
  echo "Nao prova completude, verdade do documento nem conformidade legal."
}

cmd_selftest() {
  local tmp; tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' RETURN
  local checks=0
  ok() { checks=$((checks + 1)); echo "ok $checks - $1"; }
  local h1 h2 h3 h4
  h1="$(printf 'a%.0s' {1..64})"; h2="$(printf 'b%.0s' {1..64})"
  h3="$(printf 'c%.0s' {1..64})"; h4="$(printf 'd%.0s' {1..64})"
  # Ensaio declarado: numeros inventados para provar recomputacao.
  # Caso real fecha periodo real; ensaio nao conta como travessia.
  cat > "$tmp/lancamentos.txt" <<EOF
2026-12-03|venda-001|caixa|15000|0|$h1|VENDA_AVISTA|-
2026-12-03|venda-001|receita-vendas|0|15000|$h1|VENDA_AVISTA|-
2026-12-10|compra-001|estoque|8000|0|$h2|COMPRA_ESTOQUE|-
2026-12-10|compra-001|fornecedores|0|8000|$h2|COMPRA_ESTOQUE|-
2026-12-15|ajuste-001|despesa-diversa|500|0|$h3|EXCECAO|julgamento-contador-2026-12-15
2026-12-15|ajuste-001|caixa|0|500|$h3|EXCECAO|julgamento-contador-2026-12-15
EOF
  cmd_close "$tmp/lancamentos.txt" "2026-12" "$tmp/fechamento.json" >/dev/null
  ok "close fecha periodo de ensaio (3 lancamentos, debito=credito=23500)"
  grep -q '"debit_cents": 23500' "$tmp/fechamento.json" || die "total errado no fechamento"
  grep -q '"exceptions": 2' "$tmp/fechamento.json" || die "excecoes nao contadas"
  ok "totais e excecoes nomeadas no fechamento"
  cmd_verify "$tmp/lancamentos.txt" "$tmp/fechamento.json" >/dev/null
  ok "verify recomputa e aceita"
  # Reordenar linhas nao muda o fechamento (ordem canonica).
  LC_ALL=C sort -r "$tmp/lancamentos.txt" > "$tmp/reordenado.txt"
  cmd_verify "$tmp/reordenado.txt" "$tmp/fechamento.json" >/dev/null
  ok "ordem de apresentacao nao muda o fechamento"
  # Adulterar um centavo recusa.
  sed 's/|15000|/|15001|/' "$tmp/lancamentos.txt" > "$tmp/adulterado.txt"
  if ( cmd_verify "$tmp/adulterado.txt" "$tmp/fechamento.json" >/dev/null 2>&1 ); then
    die "adulteracao de um centavo passou"
  fi
  ok "um centavo adulterado recusa"
  # Lancamento que nao fecha recusa no close.
  printf '2026-12-20|quebrado-001|caixa|100|0|%s|VENDA_AVISTA|-\n' "$h4" >> "$tmp/lancamentos.txt"
  if ( cmd_close "$tmp/lancamentos.txt" "2026-12" "$tmp/outro.json" >/dev/null 2>&1 ); then
    die "lancamento desbalanceado fechou"
  fi
  ok "partida que nao fecha recusa por nome"
  # Excecao sem referencia recusa.
  cat > "$tmp/sem-ref.txt" <<EOF
2026-12-05|x-001|caixa|100|0|$h1|EXCECAO|-
2026-12-05|x-001|receita-vendas|0|100|$h1|EXCECAO|-
EOF
  if ( cmd_close "$tmp/sem-ref.txt" "2026-12" "$tmp/sem-ref.json" >/dev/null 2>&1 ); then
    die "excecao sem referencia fechou"
  fi
  ok "julgamento humano sem referencia nomeada recusa"
  # Fora do periodo recusa.
  sed 's/2026-12-05/2026-11-05/g' "$tmp/sem-ref.txt" > "$tmp/fora.txt"
  sed -i 's/EXCECAO|-/VENDA_AVISTA|-/g' "$tmp/fora.txt"
  if ( cmd_close "$tmp/fora.txt" "2026-12" "$tmp/fora.json" >/dev/null 2>&1 ); then
    die "lancamento fora do periodo fechou"
  fi
  ok "lancamento fora do periodo recusa"
  echo "selftest accounting_close: $checks/$checks"
}

case "${1:-}" in
  close) shift; cmd_close "$@" ;;
  verify) shift; cmd_verify "$@" ;;
  selftest) cmd_selftest ;;
  *) die "uso: accounting_close.sh close|verify|selftest ..." ;;
esac
