# Monitor de tráfego com alertas

Projeto final de Redes de Computadores II (IFPI). O sistema gera tráfego de teste em `127.0.0.1`, captura os pacotes, analisa o `.pcap`, aplica regras de alerta e apresenta o resultado num dashboard web.

```
simulador.py ──► servidor_lab.py
      │                 │
      └──── tráfego no loopback ────► captura.py ──► captura.pcap ──► analise.py ──► api.py ──► dashboard/
```

Esta é uma versão simplificada do projeto, escrita para ser explicada linha a linha. O passo a passo de cada etapa está no [`ROTEIRO.md`](ROTEIRO.md).

## Arquivos

| Arquivo | Papel |
|---|---|
| `config.py` | Portas, marcador, duração da captura e limites das regras |
| `servidor_lab.py` | Servidor do laboratório: HTTP na 8000, eco TCP na 9000, UDP na 9001 |
| `simulador.py` | Gera os 5 cenários de teste |
| `captura.py` | Captura os pacotes das portas do laboratório e grava `captura.pcap` |
| `analise.py` | Lê o `.pcap`, extrai os dados de cada pacote e aplica as 4 regras de alerta |
| `api.py` | API REST (FastAPI) com as rotas `/resumo`, `/pacotes`, `/dns` e `/alertas`; também serve o dashboard |
| `dashboard/` | Página web (HTML, CSS e JavaScript) que consome a API |
| `public/recurso.txt` | Arquivo entregue pelo servidor HTTP |
| `captura.pcap` | Captura gerada pela dupla com os 5 cenários |
| `testes/estudo_de_caso.pcap` | Captura da aula, para testar a análise (inclusive DNS) sem `sudo` |

## Instalação

Desenvolvido e testado no Python 3.14, no macOS.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

As dependências são `scapy` (captura e leitura de pacotes), `fastapi` e `uvicorn` (API).

## Como executar

São três terminais, nesta ordem. Rode todos na pasta do projeto.

**1. Servidor do laboratório**

```bash
.venv/bin/python servidor_lab.py
```

**2. Captura** (precisa de privilégio de administrador)

```bash
sudo .venv/bin/python captura.py
```

O `sudo` não usa o ambiente virtual ativado, por isso o caminho completo do Python. A captura dura 60 segundos e grava `captura.pcap`. O Ctrl+C encerra antes e salva o que já foi capturado.

**3. Simulador**, enquanto a captura está rodando

```bash
.venv/bin/python simulador.py
```

Leva cerca de 12 segundos. Ao terminar, espere a captura acabar e desligue o servidor com Ctrl+C.

**4. API e dashboard**, depois que a captura terminar

```bash
.venv/bin/python -m uvicorn api:app --port 8080
```

Abra `http://127.0.0.1:8080/`. A documentação automática da API fica em `http://127.0.0.1:8080/docs`.

A API analisa o `.pcap` uma vez, ao iniciar: depois de uma captura nova, reinicie a API. Para analisar outro arquivo:

```bash
PCAP=testes/estudo_de_caso.pcap .venv/bin/python -m uvicorn api:app --port 8080
```

A análise também pode ser vista no terminal, sem a API:

```bash
.venv/bin/python analise.py testes/estudo_de_caso.pcap
```

### Windows

- Troque `.venv/bin/python` por `.venv\Scripts\python`.
- Instale o [Npcap](https://npcap.com/) marcando a opção de captura de **loopback**.
- Rode a captura num terminal **como Administrador**, sem `sudo`.

## Portas

| Porta | Uso |
|---|---|
| 8000 | HTTP do laboratório |
| 9000 | Eco TCP |
| 9001 | UDP |
| 8080 | API e dashboard |

A API não usa a 8000, que é o padrão do uvicorn, porque ela é do laboratório: duas aplicações não podem escutar na mesma porta. A captura usa um filtro BPF com as portas 8000, 9000 e 9001, então o tráfego da API e de outros programas no loopback não entra no `.pcap`.

Como a API também entrega o dashboard, a página e os dados têm a mesma origem (`http://127.0.0.1:8080`) e não é preciso configurar CORS.

## Cenários de teste

| Cenário | O que o simulador faz |
|---|---|
| Tráfego normal | Eco TCP, mensagem UDP e `GET /recurso.txt` |
| Marcador | Envia `EVENTO_SUSPEITO` por TCP |
| Rajada UDP | 15 datagramas para a porta 9001, pelo mesmo socket, em poucos milissegundos |
| Recurso restrito | 3 × `GET /admin`, que responde 403 |
| Credencial em texto claro | `GET /login?usuario=aluno&senha=teste123` |

## Regras de alerta

| Regra | Dispara quando |
|---|---|
| Marcador encontrado | `EVENTO_SUSPEITO` aparece no conteúdo (payload) de um pacote |
| Rajada UDP | 10 ou mais pacotes UDP para o mesmo destino (IP:porta) em até 5 s |
| Tentativas repetidas | 3 ou mais respostas HTTP 403 para o mesmo cliente em até 60 s |
| Credencial em texto claro | `senha=`, `password=` ou `pass=` legível no payload TCP |

Os limites ficam em `config.py`. A rajada e as tentativas usam uma **janela deslizante**: para cada pacote do grupo, a análise verifica se o pacote N − 1 posições à frente chegou dentro do limite de tempo.

O status HTTP é lido do conteúdo do pacote (uma resposta começa com `HTTP/1.`), não da porta. As tentativas repetidas são agrupadas pelo IP de **destino** da resposta 403, que é o cliente que fez os pedidos.

Cada alerta descreve um **comportamento a investigar**: a captura mostra o que passou pela rede, não a intenção de quem enviou. As senhas nunca são guardadas nem exibidas completas, só mascaradas (por exemplo, `te****23`). Todos os dados de teste são fictícios.

## Resultados

### `captura.pcap`

126 pacotes (94 TCP e 32 UDP) em 12,03 segundos, sem nenhuma conexão encerrada com RST. Gera 5 alertas:

1. Marcador encontrado, em 2 pacotes (o pedido e o eco do servidor).
2. Rajada UDP: 15 datagramas para `127.0.0.1:9001`.
3. Rajada UDP: as 15 respostas do servidor para a porta do cliente.
4. Tentativas repetidas: 3 respostas HTTP 403 para `127.0.0.1` em 0,002 s.
5. Credencial em texto claro: `senha=te****23`.

A rajada gera dois alertas porque o servidor UDP responde a cada datagrama, e a regra conta por destino: os pedidos vão para a porta 9001, e as respostas, para a porta do cliente.

### `testes/estudo_de_caso.pcap`

569 pacotes (470 TCP e 99 UDP), 99 registros DNS (um deles para um nome que não existe) e respostas HTTP 200, 401 e 403. Nenhum alerta: há só uma resposta 403, e a senha desse arquivo vem em JSON (`"senha": "..."`), formato que esta versão não procura.

### Como ler um alerta

Usando o alerta de tentativas repetidas como exemplo:

- **Fato observado:** 3 respostas HTTP 403 para `127.0.0.1` em 0,002 s.
- **Interpretação do sistema:** tentativas repetidas de acesso a recurso restrito, comportamento a investigar.
- **O que a captura não permite concluir:** a intenção de quem fez os pedidos.

## Limitações

- **Um pacote não é uma requisição completa.** A análise é feita pacote a pacote. Uma mensagem da aplicação pode ser dividida em vários segmentos TCP: por isso o status HTTP só aparece no primeiro pacote da resposta, e um texto dividido entre dois segmentos não seria encontrado.
- **Só o formato `campo=valor` é detectado.** Senhas em JSON ou em cabeçalhos (`Authorization`) não geram alerta.
- **Conteúdo cifrado não é legível.** No `estudo_de_caso.pcap`, o tráfego TLS (porta 443) só mostra endereços, portas e tamanhos.
- **A captura é local.** Todo o tráfego do laboratório passa pela interface de loopback (`127.0.0.1`), então a origem e o destino são sempre a mesma máquina.
- **A API não percebe mudanças no `.pcap`.** Os dados são calculados uma vez, ao iniciar; uma captura nova exige reiniciar a API.
