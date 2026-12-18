# Testemunha sem pedágio

Quem constrói não pode ser o único inspetor de si mesmo. Mas o
inspetor também não pode virar dono da estrada.

Testemunhas independentes reais hoje: **0**. Este documento não
muda esse número. Ele nomeia a diferença entre dois desenhos de
verificação independente — e por que só um deles é uma estrada.

## O sinal, fonte primária primeiro

Em 16 de dezembro de 2026, os procuradores-gerais de Rhode Island,
Kentucky, Novo México e New Hampshire processaram, em corte federal
de Rhode Island, entidades ligadas a Alphabet, Anthropic, Google,
OpenAI, Meta, SpaceX, Alibaba, DeepSeek, Moonshot AI e Z.ai.

Segundo o comunicado do gabinete do procurador-geral de Rhode
Island, eles pedem, entre outras coisas:

- parar treino e lançamento de IA de alto risco até os modelos
  serem estabelecidos como razoavelmente seguros, com verificação
  independente;
- monitores aprovados pela corte e pagos pelas empresas, com
  acesso a sistemas, pessoal e informação;
- divulgação de incidentes e quase-incidentes de segurança a
  auditores independentes e ao público.

O mesmo comunicado diz que a ação não pede penalidades financeiras
nem restrição à IA comercial comum. São alegações e pedidos de uma
parte; nenhuma decisão da corte foi relatada na fonte. Nada aqui
trata alegação como fato provado.

Fonte primária: comunicado do gabinete do procurador-geral de
Rhode Island, 16 de dezembro de 2026.
<https://riag.ri.gov/press-releases/attorney-general-neronha-bipartisan-coalition-sue-ai-companies-seeking-independent>

## Dois desenhos, um osso

A dor é a mesma na rua e no topo: uma decisão atinge alguém —
conta bloqueada, corrida cancelada sem explicação, modelo lançado
sem inspetor — e quem foi atingido não tem recibo para contestar.

O desenho pedido na ação é um **monitor de permissão**: aprovado
pela corte, pago pela empresa inspecionada, com poder de travar o
lançamento. Pode proteger. Também concentra a travessia numa porta
só: quem aprova o monitor, quem paga o monitor e quem pode trocar
o monitor decidem quem passa. Porta de permissão pode virar
pedágio — e pedágio pode virar prisão com carimbo oficial.

O desenho deste repositório é **verificação sem fiador**: ninguém
precisa acreditar no inspetor, porque qualquer estranho recomputa
a prova sozinho.

| Pergunta | Monitor de permissão | Testemunha sem pedágio |
| --- | --- | --- |
| Quem escolhe quem testemunha? | A corte aprova; a empresa paga | Quem verifica, como dado (`nexo_witness_policy_v1`) |
| Quem pode conferir? | Quem tem acesso ao monitor | Qualquer estranho, offline |
| O que a pessoa atingida carrega? | Um pedido ao inspetor | Um recibo na própria mão ([recibo de rua](NEXO_RECIBO_DE_RUA.md)) |
| Se a testemunha for capturada? | Troca-se o monitor, se a porta deixar | A divergência vira evidência pública de equivocação (`nexo_witness_equivocation_v1`); a política remove a testemunha sem trocar o verificador |
| Prova é exigida para quê? | Para ter permissão de existir/lançar | Opcional para agir; necessária para contestar poder |

Eles pedem um inspetor. Nós construímos meios para ninguém
precisar acreditar no inspetor.

## O que já existe aqui, com limite declarado

- Política de quorum como dado do verificador, frescor com recusa
  nomeada de co-assinatura velha, futura, duplicada ou fora da
  política, em Rust e no verificador Zig offline.
- Evidência de equivocação portátil: duas co-assinaturas
  incompatíveis sob uma chave viram prova que qualquer um carrega
  e confere; par sem conflito não pode ser cunhado como evidência.
- Monitor operável por estranho, recusando rollback e tip
  conflitante na altura aceita.
- Recibo de rua: hash calculado na máquina de quem sofreu a
  decisão, só o código é público, conteúdo nunca sai da mão da
  pessoa. Prova existência e integridade, não injustiça.
- Auditoria offline de um comando, com números e o comando que
  reproduz cada um ([auditoria offline](NEXO_AUDITORIA_OFFLINE.md)).

Limite que não suavizamos: mecanismo provado não é independência
social. Hoje quem opera a testemunha somos nós, e o número na
primeira página continua **0 testemunhas independentes reais**.
Ele só muda quando um terceiro independente verificar e disser em
público que verificou, com método. Este documento não é essa
travessia; é a placa na estrada dizendo por que a travessia não
precisa de pedágio.

## O que este sinal não prova

- Não prova que as alegações da ação são verdadeiras, nem que a
  corte concederá o pedido. Nenhuma decisão foi relatada.
- Não prova que este projeto será adotado por corte, empresa,
  sindicato ou entregador. Adoção não nasce de documento.
- Não prova que monitor de permissão é sempre ruim: para risco
  catastrófico, uma porta pode ser a ferramenta certa. A tese aqui
  é mais estreita — onde a prova pode ser recomputada por
  qualquer um, exigir permissão para verificar é pedágio, não
  segurança.
- Não muda a coluna social: continua 0 até a primeira verificação
  independente dita em público.

A pergunta que fez este projeto — quem testemunha a decisão? —
chegou à corte federal sem nós. A resposta que construímos é uma
estrada que continua verdadeira mesmo se nós sumirmos: prova
aberta, quorum de quem verifica, recibo na mão da pessoa, captura
visivelmente cara e reversível.
