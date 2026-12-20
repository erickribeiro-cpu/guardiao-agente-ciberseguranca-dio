# GuardiAI — Agente Inteligente para Cibersegurança e Análise de Vulnerabilidades

Projeto final da formação em Cibersegurança da DIO. A partir do DIO Agent,
especializei o agente como **GuardiAI**: um especialista em segurança de
aplicações (AppSec) que, em vez de responder direto, entende o contexto,
avalia impacto, probabilidade e severidade, pergunta antes de agir e orienta
a correção.

## A especialização e por quê

O mentor genérico de estudos virou um agente de cibersegurança porque essa é a
área da formação e porque eu quero montar meu próprio agente depois. A
especialização fica só em arquivos Markdown — persona, conhecimento e skill —
rodando dentro de um harness, sem código de agente novo.

## Arquivos criados ou alterados

- `agent/persona.md` — persona do GuardiAI: especialista em AppSec, que
pergunta sobre autorização e contexto antes de analisar ou sugerir comandos.
- `agent/knowledge/security-basics.md` — fundamentos de segurança ensinados ao
agente: vulnerabilidade, ameaça, risco, a tríade confidencialidade,
integridade e disponibilidade, e boas práticas.
- `skills/vulnerability-analysis/SKILL.MD` — skill nova de análise de
vulnerabilidades, com nome e descrição, registrada na tabela de skills do
`AGENTS.md`.
- `AGENTS.md` — definição do agente atualizada com a especialização e a nova
skill.
- `agent/app.py` — código de laboratório com login vulnerável a SQL Injection
(query montada com f-string), criado para o agente analisar.
- `agent/app_seguro.py` — versão corrigida do login, com consulta
parametrizada.
- `agent/migrar_senhas.py` — script de laboratório relacionado à migração de
senhas.

## Como rodar

Instalei o **Hermes** pelo terminal e rodei o agente dentro da pasta do
projeto, no terminal integrado do VS Code:

```bash
hermes
```

O harness lê o `AGENTS.md` e o agente já responde como GuardiAI. Antes da
especialização, ele se apresentava como mentor de estudos da DIO; depois,
passou a conduzir a análise como profissional de segurança.

## Validação

- Perguntei sobre analisar vulnerabilidade em um servidor Ubuntu exposto. O
GuardiAI perguntou primeiro se o servidor era meu ou da empresa e se eu
tinha autorização, e separou os caminhos: incidente já visto, auditoria para
deixar o servidor mais seguro, ou estudo em laboratório.
- Escolhi deixar o servidor mais seguro. Ele sugeriu a ordem: inventário de
portas e serviços, atualizações de segurança, firewall negando entrada por
padrão e liberando só o necessário, SSH por chave com login de root
desativado, proteção contra tentativas repetidas e logs.
- O código de laboratório `agent/app.py` mostra a falha de SQL Injection e o
`agent/app_seguro.py` mostra a correção com consulta parametrizada: o dado do
usuário nunca entra direto no comando SQL.

Os testes usam só código e ambiente meus, de laboratório. Nenhuma chave de API
ou dado real está neste repositório.

## Melhoria escolhida

A melhoria que eu escolhi foi a skill `vulnerability-analysis`: ela faz o
agente seguir um roteiro de análise — contexto, impacto, probabilidade,
severidade e correção — em vez de responder de forma genérica. É a peça que
mais pesa no portfólio, porque mostra como especializar um agente só com
arquivos.


