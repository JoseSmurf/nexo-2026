# Nascimento oficial — experimento sem o criador

Estado declarado antes do elogio: mecanismo provado em código,
**0 testemunhas independentes reais** em produção hoje. Nascimento
oficial não é anúncio; é o dia em que um estranho verifica sem o
criador na sala e declara publicamente, com método, se bateu ou
não bateu. Até esse dia, esta página é desenho executável, não fato.

## Uma só direção

Independência não se pede a terceiros; constrói-se uma porta que
não precisa de licença. O pacote do estranho é o que já existe,
ligado num gesto só:

```bash
bash scripts/creator_absent_experiment.sh selftest
```

O ensaio, offline e sem rede, prova em mecanismo:

1. Produtor cria recibo de rua do próprio documento; só hash e
   tamanho saem, conteúdo e caminho nunca vazam no recibo.
2. Estranho verifica sem o criador presente e sem pedir permissão.
3. Documento adulterado é recusado por nome, nunca reparado.
4. O limite da omissão é declarado na própria saída: completude
   não provada, o que nunca foi registrado continua invisível.
5. `nexo-witness pubkey` registra a testemunha antes da primeira
   co-assinatura, semente nunca impressa; binário ausente é
   nomeado, nunca fingido.

Esquema do ensaio: `nexo_creator_absent_experiment_v1`.

## Critério de nascimento (falsificável)

O número social muda de 0 para 1 somente quando, ao mesmo tempo:

- uma pessoa real fora da equipe, não treinada, não paga e não
  orientada pelos criadores, executa a verificação em máquina
  própria, com o criador indisponível;
- o teste adversarial roda junto: alteração, omissão declarada,
  divergência e tentativa de reescrita são recusadas por nome;
- a declaração pública traz método, ajuda recebida (se houve),
  resultado — inclusive "não bateu" — e identidade estável ou
  pseudônimo responsável;
- código, entradas, saídas, falhas, tempos e limites ficam
  reproduzíveis por quem chegar depois.

Ensaio local, por melhor que seja, não conta como travessia.
Primeiros ganham reconhecimento verificável, nunca autoridade;
últimos conservam a mesma capacidade de verificar e contestar,
grátis e offline. Reconhecimento não é autoridade.

## O que não conta

- Verificação feita pelo próprio criador ou por IA da equipe.
- Testemunha treinada, paga ou orientada para aprovar.
- Recibo publicado sem declaração pública de terceiro.
- Pendente apresentado como ancorado; ensaio como adoção.
- Moeda, escassez ou prêmio que concentra como atalho de adoção.

## Limite que continua aberto

Recibo prova existência, integridade, data e recomputação do que
foi apresentado. Não prova justiça, completude, verdade do
documento nem conformidade legal, e não desbloqueia conta. A
pessoa gerar evidência do próprio lado reduz a omissão da
plataforma, mas não a apaga. Nascimento oficial não promete
dinheiro, adoção nem justiça; promete uma porta verdadeira, com o
limite na primeira página, para quem precisa atravessar sem
licença — e para continuar de pé se os criadores sumirem.
