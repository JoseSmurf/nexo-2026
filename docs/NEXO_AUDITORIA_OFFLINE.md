# Auditoria Offline de Um Comando — Apêndice de Números

Um estranho, sem rede e sem nós na sala:

```bash
bash scripts/audit_offline.sh
```

O comando constrói o verificador Zig duas vezes em diretórios
limpos e diferentes, remove os caminhos de debug (`strip` — os
únicos bytes que diferiam), e exige binário byte-idêntico com o
mesmo SHA-256 impresso dos dois lados. Depois roda a suíte do
verificador (vetores da spec incluídos), verifica as amostras
entregues no repositório — auditoria, cadeia, âncora com rotação,
co-assinatura de testemunha, quorum sob política do verificador,
monitor e evidência de equivocação, chaves sempre de fora dos
arquivos — e o autoteste do recibo de rua
(`docs/NEXO_RECIBO_DE_RUA.md`). O relatório sai em
`audit-out/audit-report.txt` com versões, hashes, contagem de
checagens e limites declarados.

Requisitos: Zig 0.16.0 (a versão do CI; outra versão recusa por
nome, salvo `NEXO_AUDIT_ALLOW_ZIG_VERSION=1`, e o relatório declara
a diferença), `strip` e uma ferramenta de SHA-256. Nenhuma rede é
usada; os builds rodam com caches locais em diretórios temporários.

## O que isso prova — e o que não prova

Prova: dado o mesmo código-fonte, receita e ambiente declarado, o
artefato é byte-idêntico em diretórios distintos; o verificador
aceita as amostras e recusa o que os testes mandam recusar;
verificar é mais simples que construir — um comando.

Não prova: que o compilador é honesto, que a máquina do auditor
está limpa, que a cadeia de suprimento está pura, nem que o
código-fonte é o que o leitor acha que é. Reproduzível é uma
propriedade, não um atestado de pureza. Amostras são fixtures:
provam comportamento do verificador, não uma implantação viva.

Testemunhas independentes reais hoje: **0**. Este comando prova
mecanismo que estranho repete sozinho, não independência social.
Captura continua possível; o desenho a torna visivelmente cara —
quorum como dado do verificador, equivocação como evidência
portátil — e reversível por quem está fora, sem trocar o código do
verificador.

## Números, cada um com o comando que o reproduz

Contadores medidos, nunca copiados: `scripts/check_readme_consistency.sh`
falha se este apêndice, o README e a medição divergirem.

- Rust tests: 486
- Julia tests: 218
- Zig tests: 40
- Total tests: 744

| Número | Comando que reproduz |
|---|---|
| Rust tests | `cargo test --all-features -- --list \| grep -c ': test$'` |
| Julia tests | `julia --project=./julia julia/test/runtests.jl` (somar os totais de cada testset) |
| Zig tests | `cd tools/zig && zig test src/verify.zig` |
| Biblioteca Rust | `cargo test --lib -q` |
| Núcleo leve | `cargo test --no-default-features --lib -q` |
| Consistência de contadores | `bash scripts/check_readme_consistency.sh` |
| Guarda de cadeia de suprimento | `bash scripts/check_supply_chain_surface.sh` |
| Dependências | `cargo deny check` |
| Formatação | `cargo fmt --check` |
| Lint fail-closed | `cargo clippy --all-targets --all-features -- -D warnings` |
| Núcleo de confiança inteiro | `bash scripts/run_trust_core_checks.sh` |
| Build reproduzível + amostras | `bash scripts/audit_offline.sh` |
| Recibo de rua (autoteste) | `bash scripts/street_receipt.sh selftest` |
| Fuzz de contrato | ver `fuzz/README.md` (sessões com `-max_total_time`) |

Número histórico de fuzz não é número de manchete: execuções sem
crash provam ausência de crash naquelas sessões, não ausência de
bug. Quem quiser o número, roda o comando e lê a saída da própria
sessão.

## Ordem honesta

Primeira travessia antes de infraestrutura perfeita: o recibo de
rua não espera este apêndice ficar bonito, e este apêndice não
declara travessia nenhuma. Código provado e testemunhas reais são
duas colunas que nunca se somam; enquanto a segunda for zero, a
independência do produto é zero, por maior que seja a primeira.
