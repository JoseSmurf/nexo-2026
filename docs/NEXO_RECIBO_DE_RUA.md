# Recibo de Rua — Recibo de Existência e Integridade (REI)

Guia em linguagem de rua. Sem promessa, sem teatro.

> Tirei um print do bloqueio, calculei um código único desse print
> na minha máquina, e registrei esse código com data e hora. O print
> fica comigo; só o código é público. Qualquer pessoa confere que o
> print existia naquele dia e que ninguém mexeu nele depois.

## O que é

Três peças, todas na mão de quem sofreu a decisão:

1. **Um arquivo que você já tem.** Print da tela de bloqueio, e-mail
   de notificação, extrato de corrida cancelada, mensagem do app.
   Qualquer coisa que mostre a decisão que te atingiu.
2. **Um código único desse arquivo** (hash SHA-256, 64 caracteres).
   Se um byte do arquivo mudar, o código muda. Calculado na sua
   máquina; o arquivo nunca sai dela.
3. **Um registro de data desse código** (prova OpenTimestamps,
   arquivo `.ots`), ancorado publicamente. Só o código é registrado,
   nunca o conteúdo.

O recibo publicável (`nexo_street_receipt_v1`) carrega só
pseudônimo, código e tamanho do arquivo. Sem nome do arquivo, sem
caminho, sem conteúdo, sem data declarada por você — a data quem dá
é a âncora.

## Como fazer (um comando por passo)

```bash
# 1. Criar o recibo. Pseudônimo estável, nunca seu nome real:
#    3-64 caracteres, minúsculas, números, - ou _.
bash scripts/street_receipt.sh create print-bloqueio.png entregador-alfa-2026 recibo.json

# 2. Ancorar o código com data (precisa do cliente `ots` instalado;
#    sem ele, o comando recusa por nome e a âncora fica PENDENTE —
#    nada é enviado e nada finge estar ancorado).
bash scripts/street_receipt.sh anchor recibo.json

# 3. Qualquer terceiro confere. Integridade:
bash scripts/street_receipt.sh verify print-bloqueio.png recibo.json
#    Integridade + data ancorada:
bash scripts/street_receipt.sh verify print-bloqueio.png recibo.json recibo.json.hash.txt.ots
```

Guarde juntos, em dois lugares se puder: arquivo original, recibo,
`recibo.json.hash.txt` e a prova `.ots`. Perder o original é perder
o que o código protege — código sem arquivo não prova conteúdo.

## O que publicar, o que nunca publicar

Publique, se quiser tornar público: o recibo, o hash e a prova
`.ots`, ligados ao seu pseudônimo. Qualquer um confere que aquele
código existia naquela data. Se um dia você mostrar o print — num
processo, numa denúncia, numa reportagem — qualquer um confere que
o print mostrado é exatamente o arquivo daquele código público.

Nunca publique o arquivo original antes de decidir mostrar: ele pode
carregar seu nome, CPF, placa, localização e dados de outras
pessoas. O recibo foi desenhado para você não precisar expor nada
disso para provar existência e integridade.

## O que o recibo prova — e o que não prova

Prova:

- aquele arquivo exato existia na data ancorada;
- ele não foi alterado depois (um byte muda o código);
- quem confere não precisa confiar em quem criou o recibo, nem
  neste projeto: confere o código e a âncora.

Não prova:

- que a decisão foi injusta — prova de fato não é prova de direito;
- quem é o pseudônimo — e é assim de propósito;
- desbloqueio, indenização ou qualquer resultado. O recibo é
  registro à prova de alteração para contestação futura, pressão
  pública ou processo. A dor imediata ele não resolve.

Sem âncora (passo 2 pendente), o recibo ainda prova integridade
quando conferido, mas **não prova data**. A saída do `verify` diz
isso com todas as letras; não declare mais do que ela diz.

## Quando o número muda

Testemunhas independentes reais hoje: **0**.

Publicar hash não muda esse número. Ele muda quando um terceiro
independente — sindicato, advogado, jornalista, outro entregador,
uma organização com chave e custódia próprias — verifica a prova e
diz em público que verificou. Declaração mínima de quem verificou:

> Eu, [nome ou pseudônimo estável], verifiquei em [data] o recibo
> de [pseudônimo]: o arquivo mostrado bate com o código
> [hash completo] e a prova de data conferiu. Não sou o autor do
> recibo nem opero o sistema que ele contesta.

Sem essa verificação independente dita em público, qualquer número
acima de zero é maquiagem — inclusive o nosso.

## Limites honestos

- A âncora depende do cliente `ots` e dos servidores de calendário
  OpenTimestamps no momento de ancorar; só o hash do hash sai da
  máquina. Verificar a prova depois não depende deste projeto.
- Hash prova integridade do arquivo, não verdade do conteúdo: um
  print falso ancorado continua falso, só que com data.
- Pseudônimo estável liga recibos entre si ao longo do tempo; se
  isso te expõe, use pseudônimos separados e aceite perder o fio
  entre eles. A escolha é de quem carrega o risco.
- Este guia prepara a travessia; ele não é a travessia. Nenhuma
  pessoa real atravessou com este recibo ainda.
