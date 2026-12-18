# Mapa vivo dos 35% finais — 5 + 10 + 10 + 10

Este documento reformula o que falta depois do verde que declarou
**65% na coluna de código provado**. Ele não declara travessia,
adoção, piloto, auditoria externa nem operação longa. É um mapa de
prova: cada parte só muda de estado quando o critério nomeado
acontece fora da nossa vontade e pode ser conferido por estranho.

## Duas colunas, nunca somadas

| Coluna | Estado em 2026-12-18 | O que mede |
| --- | --- | --- |
| Código provado | 65% | Mecanismo construído, testado localmente e verde na main, CI lido job a job |
| Independência social | 0 testemunhas independentes reais | Pessoas e organizações fora da equipe usando, operando ou verificando porque precisam |

Enquanto a segunda coluna for **0 testemunhas independentes reais**,
a independência social do produto é 0%, mesmo com código em 65%.
Bloco social não vale igual a bloco de código e as colunas não se
somam para fabricar um número único de vaidade. Os 35% abaixo são a
estrada restante na régua combinada; cada parte declara em qual
coluna a prova mora.

Regra de leitura deste mapa:

- **Critério de prova** é o evento observável que fecha a parte.
- **Não conta** nomeia o teatro que não pode fechar a parte.
- **Limite** continua declarado mesmo depois da parte fechar.
- Parte fechada sem prova pública volta para aberta. Honestidade é
  prática, não identidade.

## Parte 1 — 5%: primeira travessia real

Coluna: independência social. É a cereja: pessoa concreta com dor
concreta atravessando porque precisa, não porque a estrada é bonita.

Trabalho:

- Recibo de rua (REI) na mão da pessoa atingida: arquivo que ela já
  tem, hash calculado na máquina dela, conteúdo nunca publicado,
  pseudônimo estável se algo for publicado.
- Âncora de data tratada sem teatro: carimbo pendente é pendente;
  só vira data ancorada depois da confirmação e da atualização da
  prova. Print precisa ficar byte a byte; foto comprimida por
  aplicativo de mensagem quebra o hash.
- Texto de rua pronto e registro de verificação preenchido no dia,
  com método declarado por quem verificou.

Critério de prova:

1. Uma pessoa fora da equipe, com caso real de decisão sem
   explicação (conta bloqueada, corrida cancelada, crédito negado ou
   equivalente), gera o próprio recibo.
2. Um terceiro que não é a equipe verifica a prova com método
   declarado e diz em público que a verificação passou, sem expor o
   conteúdo nem a identidade civil da pessoa.
3. O número muda publicamente de 0 para 1, com a declaração mínima
   de verificação independente guardada junto do recibo público.

Não conta: hash publicado sem verificação de terceiro; recibo
gerado pela equipe para si mesma; familiar ou amigo assinando por
favor; pendente apresentado como ancorado.

Limite: o recibo prova existência e integridade, não prova
injustiça e não desbloqueia conta. Uma travessia prova que a
estrada serve a uma pessoa; não prova adoção.

## Parte 2 — 10%: testemunha independente, quorum vivo, piloto

Coluna: independência social, com código de apoio apenas onde a
operação real exigir.

Trabalho:

- Organização nomeada operando testemunha com chave própria, sob
  custódia dela, em máquina e rotina dela, co-assinando checkpoints
  reais e recusando história reescrita pelo mecanismo já provado.
- Quorum vivo: política escolhida por quem verifica, com limiar
  k de n entre testemunhas que não compartilham dono, chave nem
  rotina; duplicata nunca conta; testemunha capturada vira
  evidência de equivocação portátil e sai pela política, sem trocar
  o verificador.
- Terceiro implementador trabalhando só da spec canônica e dos
  vetores compartilhados, sem orientação da equipe, incluindo
  registro e trilha.
- Piloto pequeno pagando por serviço provado — implantação, suporte,
  operação de testemunha, integração — nunca pedágio por
  verificação. Verificação aberta continua grátis para qualquer um.

Critério de prova:

1. Testemunha independente operando por janela declarada, com
   co-assinaturas públicas verificáveis e custódia declarada.
2. Quorum verificado por estranho com política dele, incluindo uma
   recusa nomeada exercitada (stale, duplicata ou fora da política).
3. Implementação de terceiro passando nos vetores da spec, com
   divergências, se houver, corrigidas na spec ou na implementação
   em público.
4. Piloto com contrato ou pagamento por serviço e relatório de
   janela dizendo o que atravessou sem confiar na equipe.

Não conta: testemunha operada pela equipe com outro nome; quorum de
chaves do mesmo dono; implementador orientado em privado; piloto
grátis de favor sem dor real; preço por verificação.

Limite: uma organização independente não é descentralização; quorum
pequeno continua capturável se os donos combinarem. O desenho torna
captura visivelmente cara e reversível, não impossível.

## Parte 3 — 10%: auditoria externa, operação longa, misturas novas

Coluna: código provado e independência social ao mesmo tempo —
auditor e operador de fora são prova social sobre código.

Trabalho:

- Auditoria externa sem orientação: auditor recebe spec, vetores,
  auditoria offline de um comando e modelo de ameaças; relatório
  bruto publicado; correções uma frente por vez, esperando verde.
- Operação longa: meses de operação com relatório de janela,
  fuzz longo agendado, caos controlado, arquivo e retenção
  ensaiados, cerimônia de chave ensaiada, rotação pública completa.
- Migração pós-quântica ensaiada: ponte assinada, anti-downgrade,
  rotação completa em público; híbrido real só com assinante
  auditado e leve. Nenhum pós-quântico de mentira entra para
  enfeitar a régua.
- Contabilidade verificável como mistura nova em caso real:
  lançamento, conferência e reconciliação repetitivos viram prova
  reproduzível sem fiador; julgamento em regra ambígua e
  responsabilidade perante a lei continuam humanos, com trilha que
  qualquer um confere. Extinção do erro escondido e do carimbo de
  confiança, não de quem estudou.

Critério de prova:

1. Relatório de auditoria externa publicado na íntegra, com achados
   corrigidos ou aceitos por escrito com limite declarado.
2. Janela longa de operação com números reproduzíveis: uptime,
   recusas nomeadas, rotações, restaurações ensaiadas.
3. Ensaio de migração executado de ponta a ponta em ambiente
   declarado, com downgrade recusado por nome nos dois
   verificadores.
4. Caso real de contabilidade verificável fechando um período com
   prova que terceiro recomputa sem confiar em quem lançou.

Não conta: auditoria orientada pela equipe; relatório resumido sem
o bruto; operação longa só em máquina da equipe sem janela pública;
ensaio pós-quântico com assinante de mentira; contabilidade
demonstrada em dado inventado.

Limite: auditoria prova o que foi examinado na janela examinada;
operação longa não prova o futuro; contabilidade verificável prova
lançamento e regra, não intenção escondida em documento.

## Parte 4 — 10%: rua dependendo da estrada

Coluna: independência social madura. Nota 10 mora aqui; 11 não é
nota de código, é quando qualquer um atravessa sem lembrar quem
construiu.

Trabalho:

- Várias testemunhas independentes com quorum real em uso por
  quem verifica, clientes pagando por serviço e operação, prova
  aberta grátis para sempre.
- Governança e sucessão documentadas: quem decide, como decisão é
  contestada, como chave e custódia passam adiante, o que acontece
  se a equipe sumir. Estrada continua verdadeira sem os donos.
- Captura visivelmente cara e reversível por quem está fora:
  equivocação pública, remoção pela política, correção como evento
  novo em altura nova, nunca reescrita secreta.
- README final: capa com dor da rua, número social verdadeiro,
  recibo simples, verificação sem fiador e limites na primeira
  tela. README fecha por último porque capa definitiva só existe
  quando a rua já atravessou.

Critério de prova:

1. Uso repetido por pessoas e organizações fora da equipe, com
   verificação pública recorrente e não só inaugural.
2. Sucessão ensaiada: custódia e governança passam para fora da
   equipe em exercício declarado, sem quebrar verificação antiga.
3. Um episódio real de contestação resolvido com prova — ou uma
   captura tentada tornada pública e revertida pela política.
4. README final publicado com os números sociais reais e o zero
   substituído apenas pelo número que a rua provou.

Não conta: dependência fabricada por pedágio; governança só no
papel sem ensaio; README final com número social inflado; sucesso
declarado pela equipe sem verificação de estranho.

Limite: 100% não é perfeição absoluta. É nenhuma confiança cega
restando no caminho e a rua dependendo da estrada, com limites
ainda declarados. Prova continua opcional para ação legítima e
necessária só para contestar poder; qualquer âncora que vire
pré-requisito para existir socialmente virou prisão e deve ser
cortada.

## Ordem e mistura

A ordem é pessoa com dor antes de infraestrutura perfeita: parte 1
não espera as outras. Código pode esperar; pessoa com dor não.
Sabores novos entram combinando e aplicando — recibo de rua,
testemunha sem pedágio, contabilidade verificável e o que a rua
ensinar — só com função no fio, número antes de adjetivo e limite
declarado. Nada neste mapa autoriza push, piloto, preço ou contato
com a rua sem a palavra de José Roberto em cada frente.
