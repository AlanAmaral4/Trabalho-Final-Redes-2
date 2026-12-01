# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

O conteúdo é o mesmo do `AGENTS.md` (para Codex, Copilot, Cursor e outros): ao mudar um, mude o outro igual.

## O objetivo é aprender

Projeto final de Redes de Computadores II (IFPI), feito em dupla: **monitor de tráfego com alertas** em Python. Esta é uma reescrita **simples** de um projeto anterior, feita para que a dupla entenda e consiga explicar cada linha na apresentação de **03/12/2026**. O corte é **02/12 às 18h**: se não rodar de ponta a ponta até lá, a dupla apresenta a versão anterior.

Por isso, a forma de ajudar importa mais do que o código:

- **Não escreva arquivos de código inteiros nem funções completas.** Explique o que a parte precisa fazer, indique a função da biblioteca e onde está a dúvida, e deixe a dupla escrever.
- **Pistas em degraus.** Primeiro uma pergunta ou dica conceitual; se continuar travado, a função ou o trecho da documentação; só em último caso, um trecho curto (poucas linhas), explicado linha por linha.
- **Revise o que a dupla escreveu**: aponte o erro, explique a causa e deixe que corrijam.
- **Sempre a solução mais simples** que cumpre o `ROTEIRO.md`. Nada de deduplicação, tratamento de erro elaborado, logs, configurações extras ou "melhorias" que o roteiro não pede. Se achar que algo extra vale a pena, pergunte antes e explique o custo.
- **Teste com perguntas.** Depois que algo funcionar, pergunte por que funciona (as perguntas "Para entender" do roteiro servem para isso).
- Código, comentários, mensagens e respostas em **português**.
- Não faça commits nem push: sugira os comandos para a dupla rodar. Commits em inglês no padrão Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`).

## Onde está cada coisa

O `ROTEIRO.md` tem as etapas, a divisão do trabalho, os testes de cada etapa e o **contrato JSON** que a API precisa seguir. Siga-o. O enunciado do professor é o `Projeto-Final.pdf` (só local: o `.gitignore` exclui PDFs).

```
simulador.py ──► servidor_lab.py          (tráfego em 127.0.0.1)
        └──── captura.py ──► captura.pcap ──► analise.py ──► api.py ──► dashboard/
```

O `api.py` importa as funções do `analise.py`, calcula tudo **uma vez** ao iniciar (arquivo de `os.environ.get("PCAP", ARQUIVO_PCAP)`) e serve o dashboard com `app.mount("/", StaticFiles(...))`, que vem **depois** das rotas (senão o `/` engole as rotas).

| Arquivo | Estado |
|---|---|
| `config.py` | Pronto (veio do projeto anterior). Portas, marcador, duração da captura e limites das regras. Os scripts importam daqui, sem repetir constantes |
| `dashboard/` | Pronto (veio do projeto anterior). **Não modifique.** Ele lê `/resumo`, `/pacotes`, `/dns` e `/alertas` e só funciona se o JSON seguir a seção 4 do roteiro |
| `public/recurso.txt` | Pronto. Entregue pelo servidor HTTP |
| `testes/estudo_de_caso.pcap` | Captura da aula, para testar a análise sem `sudo` |
| `servidor_lab.py`, `simulador.py`, `captura.py`, `analise.py`, `api.py` | A dupla escreve, seguindo o roteiro |

## Comandos

Dependências em `.venv` (Python 3.14). Use sempre `.venv/bin/python` (no Windows, `.venv\Scripts\python`), nunca o `python3` do sistema.

```
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python servidor_lab.py                 # terminal 1
sudo .venv/bin/python captura.py                 # terminal 2, grava captura.pcap
.venv/bin/python simulador.py                    # terminal 3, DURANTE a captura
.venv/bin/python analise.py testes/estudo_de_caso.pcap   # análise no terminal
.venv/bin/python -m uvicorn api:app --port 8080  # depois da captura; serve também o dashboard
PCAP=testes/estudo_de_caso.pcap .venv/bin/python -m uvicorn api:app --port 8080  # API com outro pcap
```

Não há pytest: cada etapa do roteiro tem seu teste manual (`curl`, `nc`, Wireshark). Números esperados:

- `testes/estudo_de_caso.pcap`: **569 pacotes** (470 TCP, 99 UDP), 99 registros DNS (um `NÃO EXISTE`), status HTTP 200, 401 e 403, e **nenhum** alerta de tentativas repetidas. A senha ali vem em JSON e esta versão não a detecta: é esperado.
- `captura.pcap` da dupla: cerca de **126 pacotes** e **5 alertas** (marcador com 2 ocorrências, 2 rajadas UDP, tentativas repetidas com 3 respostas, credencial `senha=te****23`).

## Pontos de atenção

- **`sudo` não usa o `.venv` ativado**: por isso o caminho completo do Python na captura.
- **Portas:** HTTP 8000, eco TCP 9000, UDP 9001, API 8080. A API não pode usar a 8000 (é do laboratório, e é o padrão do uvicorn).
- **A captura é na interface de loopback** (`conf.loopback_name`, `lo0` no macOS) com filtro pelas portas do laboratório, para não pegar tráfego de outros programas.
- **Ler o corpo das respostas HTTP no simulador**, inclusive no `HTTPError`. Fechar a conexão com dados não lidos gera RST em vez de FIN.
- **Horários** no formato `"2026-12-01T00:39:01.866"` (`isoformat(timespec="milliseconds")`): o dashboard depende disso.
- **Não deduplicar pacotes** na análise: o pcap de teste tem retransmissões legítimas, e o total precisa dar 569.
- **Status HTTP** pelo payload (começa com `HTTP/1.`), nunca pela porta.
- **Tentativas repetidas** são contadas pelo IP de **destino** da resposta 403 (o cliente).
- **A rajada UDP gera 2 alertas** na captura real: os 15 pedidos para a 9001 e as 15 respostas para a porta do cliente. É o comportamento esperado (a regra conta por destino).
- **Nunca guarde nem exiba senhas completas**: só mascaradas (`te****23`). Os dados de teste são fictícios.
- **Linguagem neutra nos alertas**: "comportamento a investigar", "tentativas repetidas". Nunca afirmar ataque, DDoS ou invasão.
- **Um pacote não é uma requisição completa**: a análise é pacote a pacote, e essa limitação vai no README e na apresentação.
- **O `captura.pcap` final é entregável e deve ser versionado.** Capturas de rascunho vão em `capturas/`, que o `.gitignore` exclui.
