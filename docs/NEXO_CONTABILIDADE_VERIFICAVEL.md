# Contabilidade verificável sem fiador obrigatório

Mistura nova do fio, preparada localmente em 2026-12-18 por palavra de
José Roberto. Estado honesto na primeira página: mecanismo de
fechamento recomputável provado em ensaio declarado, **0 testemunhas
independentes reais**, nenhum período real fechado ainda, nenhuma
adoção declarada. Código provado segue 65% e independência social
segue 0; as duas colunas nunca se somam.

## A ideia, em linguagem de rua

Hoje o número contábil vale porque um contador assinou achando que
estava certo. Se ele errou — ou escondeu — quem confere precisa
confiar de novo, em outro fiador.

Aqui o lançamento vira recibo, a regra vira código determinístico e
o fechamento do período vira prova que qualquer terceiro recomputa
centavo a centavo, sem confiar em quem lançou e sem pagar pedágio
para verificar. Inspiração no Bitcoin: a prova não pede licença a
banco nem a governo. Sem moeda, sem especulação, sem dono novo —
liberdade de conferir, não ativo para apostar.

O que morre é o contador repetitivo: lançar, conferir, reconciliar
e somar por regra clara. O que fica é o julgamento humano onde a
regra é ambígua, nomeado como exceção com referência, e a
responsabilidade perante a lei. Extinção do erro escondido e do
carimbo de confiança, não de quem estudou.

## Como funciona hoje (mecanismo provado)

`scripts/accounting_close.sh` (`nexo_accounting_close_v1`):

```bash
bash scripts/accounting_close.sh close  lancamentos.txt 2026-12 fechamento.json
bash scripts/accounting_close.sh verify lancamentos.txt fechamento.json
bash scripts/accounting_close.sh selftest
```

Cada perna de lançamento é uma linha canônica:

```text
data|id|conta|debito_centavos|credito_centavos|doc_sha256|regra|excecao
2026-12-03|venda-001|caixa|15000|0|<sha256 do documento>|VENDA_AVISTA|-
2026-12-03|venda-001|receita-vendas|0|15000|<sha256 do documento>|VENDA_AVISTA|-
```

- Valores são inteiros em centavos; float e negativo recusam.
- Cada lançamento fecha débito = crédito (partida dobrada) e o
  período inteiro fecha; partida que não fecha recusa por nome.
- O documento que sustenta a perna fica com o dono; só o SHA-256
  dele entra, como no recibo de rua. Conteúdo nunca é publicado.
- Regra normal carrega o nome da regra determinística aplicada.
  Julgamento humano é `EXCECAO` com referência nomeada obrigatória;
  exceção sem referência recusa, e regra normal fingindo exceção
  também recusa.
- Ordem de apresentação não muda o fechamento: linhas são ordenadas
  canonicamente e ligadas por cadeia de hash; duplicata nunca conta
  nem some em silêncio.
- O fechamento publica só totais, contagens, exceções nomeadas e
  hashes (cadeia e saldos). Um centavo adulterado, lançamento
  alterado ou acrescentado depois recusa na recomputação.

Selftest de ensaio: 8/8 (fecha, totais, verifica, reordenação,
centavo adulterado, partida desbalanceada, exceção sem referência,
fora do período). Os números do ensaio são inventados para provar
recomputação; ensaio não conta como caso real nem como travessia.

## O caso real pequeno (critério, ainda não executado)

O primeiro caso que conta é pequeno e de verdade: um mês de um
trabalhador ou pequeno negócio — por exemplo um entregador ou MEI —
com documentos reais guardados na mão dele, lançamentos gerados a
partir deles, fechamento publicado só com hashes e totais, e um
terceiro que não é a equipe recomputando e dizendo em público, com
método declarado, que o fechamento bate. Exceções, se houver,
nomeadas com o julgamento de quem responde por elas.

Só esse evento fecha o item "contabilidade verificável em caso
real" da parte 3 do mapa dos 35%. Dado inventado, familiar assinando
por favor e fechamento conferido só pela equipe não contam.

## Testemunha sem pedágio

O fechamento pode ser co-assinado pelo protocolo de testemunha já
provado (quorum como dado de quem verifica, frescor, evidência de
equivocação portátil): testemunha atesta que viu aquele fechamento
naquela altura, sem virar dona do número nem pedágio para conferir.
Verificação continua aberta e grátis para qualquer um, com ou sem
testemunha. Hoje são **0 testemunhas independentes reais**; co-
assinatura da própria equipe provaria mecanismo, não independência.

## O que prova e o que não prova

Prova: os lançamentos apresentados balanceiam, seguem as regras
nomeadas ou exceções nomeadas, e recomputam exatamente para o
fechamento publicado. Erro escondido dentro do que foi apresentado
não sobrevive à recomputação de um estranho.

Não prova:

- **Completude.** Lançamento omitido inteiro não aparece aqui.
  Completude exige fonte independente conferível (extrato, sequência
  de documentos, recibos da outra ponta) ligada ao fechamento —
  trabalho futuro nomeado, não promessa escondida.
- **Verdade do documento.** Hash prova que o documento é o mesmo,
  não que ele diz a verdade.
- **Intenção.** Regra prova lançamento, não motivo.
- **Conformidade legal ou fiscal.** Isto não substitui lei, fisco,
  obrigação acessória nem responsabilidade de quem assina perante
  eles. Onde a lei exige contador, a exigência continua até a lei
  mudar; o que muda é que o número dele passa a ser conferível por
  qualquer um, e o erro dele deixa de ser invisível.

## Ordem

Pessoa com dor antes de infraestrutura perfeita: o caso real
pequeno vem antes de plano de contas completo, imposto automático
ou integração com fisco. Cada mistura nova entra só com função no
fio, número antes de adjetivo e limite declarado. Nada aqui
autoriza push, piloto, preço ou contato com a rua sem a palavra de
José Roberto em cada frente.
