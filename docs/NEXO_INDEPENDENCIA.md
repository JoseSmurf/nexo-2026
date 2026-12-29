# Independência — a porta sem licença

Estado declarado antes do elogio: mecanismo provado em código,
**0 testemunhas independentes reais** em produção hoje. Esta página
não muda coluna nenhuma; ela escreve a porta para um estranho entrar
sem pedir licença — e o limite que impede a porta de virar propaganda.

## A frase da porta

Decisão sem recibo é poder no escuro. Aqui, a pessoa guarda o
documento, só o hash sai, qualquer um recomputa e a testemunha
co-assina sem pedágio obrigatório — sem precisar confiar no
construtor.

## O que já existe sem depender de ninguém

- Recibo de rua: hash local de um arquivo que a pessoa já tem,
  recibo publicável sob pseudônimo, data ancorada, verificação por
  terceiro sem expor o conteúdo (`docs/NEXO_RECIBO_DE_RUA.md`).
- Verificador offline independente em Zig: reproduz a verificação
  sem o programa original e sem rede; depende de energia e do
  arquivo íntegro, não de internet nem de permissão.
- Testemunha de chave própria: `nexo-witness pubkey` imprime só a
  chave pública e o identificador da chave, para um estranho se
  registrar numa política de quorum antes da primeira co-assinatura;
  a semente nunca é impressa e nada é assinado nesse passo.
- Quorum escolhido por quem verifica: política como dado do
  verificador, duplicada nunca conta, recusa nomeada para
  co-assinatura fora da política, vencida ou futura além da margem.
- Equivocação portátil: duas co-assinaturas incompatíveis viram
  evidência que qualquer um carrega e confere, sem pedir ao operador.
- Contabilidade recomputável centavo a centavo por terceiro, sem
  pedágio (`docs/NEXO_CONTABILIDADE_VERIFICAVEL.md`).

## Primeiros e últimos

Quem chega primeiro pode ganhar reconhecimento verificável: chave
pública registrada antes de operar, histórico público de
disponibilidade e de recusas nomeadas. Reconhecimento não é
autoridade: testemunha antiga não determina a verdade por
antiguidade, e reputação não vira poder de decidir sozinha.

Quem chega por último conserva a mesma capacidade fundamental de
verificar e contestar, grátis e offline. Independência não vira
propriedade de quem chegou primeiro, nem moeda, nem corrida por
escassez, nem prêmio que concentra. Os primeiros sustentam a rede
com nome e responsabilidade; os últimos entram sem licença. É
dessa tensão — depender dos primeiros e dos últimos ao mesmo
tempo — que a independência social pode nascer, se nascer.

## Quatro níveis, sem inflar

1. Técnico — verificador independente reproduz sem o programa
   original. Provado em mecanismo.
2. Criptográfico — integridade, autenticidade, equivocação
   portátil, duplicada nunca conta, quorum de quem verifica.
   Provado em mecanismo.
3. Operacional — terceiros com chave e custódia próprias
   operando. Ainda não demonstrado: 0 testemunhas independentes
   reais.
4. Social — pessoas usando e preservando sem os criadores.
   Ainda não demonstrado.

O salto do segundo para o terceiro nível é o trabalho que falta, e
nenhuma página o substitui. Código aberto não é adoção; assinatura
válida não é testemunha; mecanismo não é independência social.

## O limite da omissão, na primeira página

Recibo prova existência, integridade, data e recomputação do que
foi apresentado. Não prova justiça, completude, verdade do
documento nem conformidade legal, e não desbloqueia conta. Um
sistema verifica o que recebe; provar que uma plataforma omitiu uma
decisão que ela mesma controla continua problema aberto.

A mitigação de desenho é a pessoa gerar a evidência do próprio
lado, antes e fora da plataforma: o documento fica na mão dela, só
o hash sai. Isso reduz a omissão — porque a prova não nasce da
boa vontade de quem decidiu — mas não a apaga: o que nunca foi
registrado por ninguém continua invisível para qualquer verificador.

## Experimento sem o criador (desenho, não fato)

Um produtor publica artefatos; três verificadores independentes
executam em máquinas diferentes, sem depender do produtor; um teste
adversarial introduz alteração, omissão, divergência e tentativa de
reescrita; o criador fica indisponível e os demais continuam
verificando e preservando. Código, entradas, saídas, falhas, tempos
e limites publicados para reprodução.

Só a declaração pública de um terceiro real, com método declarado,
muda o número social de 0 para 1. Experimento desenhado não é
experimento feito, e esta página não conta como travessia.

## O que esta página não promete

Não promete dinheiro, adoção, desbloqueio de conta nem justiça.
Não é moeda, não é consenso, não é verdade global. É a porta
escrita com o limite na frente: quem precisa atravessa sem licença;
quem verifica não paga pedágio; quem construiu não é dono da prova.
