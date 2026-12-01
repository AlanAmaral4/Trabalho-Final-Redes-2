# Roteiro — Monitor de tráfego (versão simples)

Roteiro para a dupla reescrever o projeto final de Redes II numa versão **mínima e funcional**, entendendo cada linha. A apresentação é no dia **03/12/2026**.

Este roteiro diz **o que** cada arquivo faz, **quais funções** usar e **como testar**. Ele não traz o código: o código é de vocês. Quando travarem, peçam uma pista à IA (veja o `CLAUDE.md`).

O projeto anterior continua no repositório antigo, funcionando. Se esta versão não ficar pronta até o corte (seção 2), a dupla apresenta a anterior.

```
simulador.py ──► servidor_lab.py          (tráfego em 127.0.0.1)
        └──── captura.py ──► captura.pcap ──► analise.py ──► api.py ──► dashboard/
```

---

## 1. O que vem pronto do repositório anterior

| Arquivo | Por que reaproveitar |
|---|---|
| `config.py` | Portas, marcador e limites das regras. Todos os scripts importam daqui |
| `requirements.txt` | scapy, fastapi e uvicorn |
| `.gitignore` | Já exclui `.venv`, `capturas/` e o PDF |
| `public/recurso.txt` | O arquivo que o servidor HTTP entrega |
| `testes/estudo_de_caso.pcap` | Captura da aula, para testar a análise sem `sudo` |
| `dashboard/` | O front (`index.html`, `style.css`, `app.js`). **Não precisa mexer**: ele só exige que a API devolva o JSON da seção 4 |

O que vocês escrevem: `servidor_lab.py`, `simulador.py`, `captura.py`, `analise.py` e `api.py`, cerca de **250 linhas** no total.

Constantes do `config.py` que vão usar:

```
HOST = "127.0.0.1"
PORTA_HTTP = 8000      PORTA_TCP = 9000      PORTA_UDP = 9001      PORTA_API = 8080
MARCADOR = "EVENTO_SUSPEITO"
ARQUIVO_PCAP = "captura.pcap"      DURACAO_CAPTURA = 60
RAJADA_UDP_QTD = 10    RAJADA_UDP_JANELA = 5
TENTATIVAS_403_QTD = 3    TENTATIVAS_403_JANELA = 60
```

---

## 2. Divisão e prazos

| Quando | Pessoa A (gerar e capturar) | Pessoa B (analisar e servir) |
|---|---|---|
| 01/12, dia | Etapa 1: `servidor_lab.py` | Etapa 4: `analise.py`, extração |
| 01/12, dia | Etapa 2: `simulador.py` | (continua a etapa 4) |
| 01/12, noite | Juntos — etapa 3: `captura.py` e uma captura de teste | |
| 02/12, manhã | Ajuda na etapa 5 e revisa o código de B | Etapa 5: as 4 regras |
| 02/12, manhã | | Etapa 6: `api.py` |
| 02/12, tarde | Juntos — etapa 7: captura final, README, conferir os slides | |
| **02/12, 18h** | **Corte**: tudo roda de ponta a ponta? Sim, ensaiem com esta versão. Não, ensaiem com a anterior | |

**Ponto de controle em 01/12 à noite:** se servidor, simulador e captura não estiverem funcionando, parem a reescrita e passem a estudar o projeto anterior.

**Regra da dupla:** cada um explica o código do outro antes do corte. Na apresentação, qualquer um pode ser perguntado sobre qualquer arquivo.

---

## 3. Etapas

### Preparação (juntos, 15 min)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -c "import scapy, fastapi, uvicorn; print('ok')"
```

Use sempre `.venv/bin/python` (no Windows, `.venv\Scripts\python`).

---

### Etapa 1 — `servidor_lab.py` (Pessoa A, ~40 linhas)

Três servidores em `HOST`, no mesmo processo.

**HTTP na `PORTA_HTTP`**
- Crie uma classe que herda de `http.server.SimpleHTTPRequestHandler` e sobrescreva `do_GET`:
  - `self.path == "/admin"` → `self.send_error(403)`;
  - `self.path` começando com `/login` → `send_response(200)`, `send_header("Content-Type", "text/plain")`, `end_headers()` e escreva `b"login recebido\n"` em `self.wfile`;
  - qualquer outro caminho → chame o `do_GET` da classe mãe (`super().do_GET()`), que entrega os arquivos.
- Para servir a pasta `public/`, crie o handler com `functools.partial(SuaClasse, directory="public")`.
- Servidor: `http.server.ThreadingHTTPServer((HOST, PORTA_HTTP), handler)`.

**Eco TCP na `PORTA_TCP`**
- Classe que herda de `socketserver.BaseRequestHandler`, com `handle`: receba com `self.request.recv(1024)` e devolva o mesmo com `self.request.sendall(...)`.
- Servidor: `socketserver.TCPServer`.

**UDP na `PORTA_UDP`**
- Em `handle`, `self.request` é uma dupla `(dados, sock)`. Responda `b"ok\n"` com `sock.sendto(b"ok\n", self.client_address)`.
- Servidor: `socketserver.UDPServer`.

**Rodar os três juntos**
- TCP e UDP em threads: `threading.Thread(target=servidor.serve_forever, daemon=True).start()`.
- HTTP na thread principal: `serve_forever()`. Com `daemon=True`, o Ctrl+C encerra tudo.
- Antes de criar os servidores, `socketserver.TCPServer.allow_reuse_address = True` evita o erro "address already in use" ao reiniciar.

**Testar**, com o servidor rodando, em outro terminal:

```bash
curl -i http://127.0.0.1:8000/recurso.txt                         # 200 e o conteúdo
curl -i http://127.0.0.1:8000/admin                               # 403 Forbidden
curl -i "http://127.0.0.1:8000/login?usuario=aluno&senha=teste123"  # 200 login recebido
echo ola | nc -w 1 127.0.0.1 9000                                 # devolve "ola"
echo oi | nc -u -w 1 127.0.0.1 9001                               # devolve "ok"
```

**Para entender:** o que muda entre 403 e 404? Por que o TCP precisa de `recv`/`sendall` e o UDP de `sendto`?

---

### Etapa 2 — `simulador.py` (Pessoa A, ~30 linhas)

Os 5 cenários do PDF, em sequência, com `time.sleep(3)` entre eles e um `print` antes de cada um.

| # | Cenário | Como fazer |
|---|---|---|
| 1 | Tráfego normal | Eco TCP com `"ola"`, um datagrama UDP e `GET /recurso.txt` |
| 2 | Marcador | Eco TCP com uma mensagem contendo `MARCADOR` |
| 3 | Rajada UDP | **Um** socket UDP, 15 `sendto` seguidos (ex.: `f"msg {i}"`) |
| 4 | Recurso restrito | 3 × `GET /admin` |
| 5 | Credencial | `GET /login?usuario=aluno&senha=teste123` |

Ferramentas:
- TCP: `socket.create_connection((HOST, PORTA_TCP))`, depois `sendall` e `recv(1024)`, dentro de um `with`.
- UDP: `socket.socket(socket.AF_INET, socket.SOCK_DGRAM)`, `sendto(dados, (HOST, PORTA_UDP))` e `recvfrom(1024)`.
- HTTP: `urllib.request.urlopen(url)`. O 403 levanta `urllib.error.HTTPError`: trate com `try/except` (é o resultado **esperado**).

**Cuidado importante:** sempre **leia o corpo** da resposta HTTP (`resposta.read()`, e `erro.read()` no `HTTPError`). Fechar a conexão com dados não lidos faz o sistema mandar **RST** em vez de FIN, e a captura fica com conexões "cortadas".

Não imprima a senha no terminal: mostre `senha=(oculta)`.

**Testar:** com o servidor rodando, `.venv/bin/python simulador.py` termina sem erro em cerca de 12 s, e o terminal do servidor mostra os pedidos.

**Para entender:** por que a rajada usa um único socket? Por que o 403 vira exceção no `urllib`?

---

### Etapa 3 — `captura.py` (juntos, ~5 linhas)

```
sniff(iface=conf.loopback_name, filter=FILTRO, timeout=DURACAO_CAPTURA)  →  lista de pacotes
wrpcap(ARQUIVO_PCAP, pacotes)
```

- `conf.loopback_name` é a interface de loopback (`lo0` no macOS). Todo o tráfego vai de 127.0.0.1 para 127.0.0.1, então só aparece ali.
- `FILTRO` (BPF): `"(tcp or udp) and (port 8000 or port 9000 or port 9001)"`, montado com as portas do `config.py`. Sem ele, o tráfego de outros programas que usam o loopback (editor, navegador) entra no `.pcap`.
- Imprima quantos pacotes foram capturados. O Ctrl+C encerra antes do tempo e o `sniff` devolve o que já pegou.

**Testar**, em três terminais e nesta ordem:

```bash
.venv/bin/python servidor_lab.py
```

```bash
sudo .venv/bin/python captura.py
```

```bash
.venv/bin/python simulador.py
```

O `sudo` precisa do caminho completo do Python porque não usa o `.venv` ativado. Abra o `captura.pcap` no Wireshark: devem aparecer cerca de 126 pacotes em 5 blocos.

**Para entender:** por que capturar exige `sudo`? O que é o three-way handshake e onde ele aparece no Wireshark?

---

### Etapa 4 — `analise.py`: extração (Pessoa B, ~60 linhas)

Funções que recebem a lista de pacotes e devolvem listas e dicionários **no formato da seção 4**. O `print` fica só num bloco `if __name__ == "__main__":`, que lê o arquivo de `sys.argv[1]` (ou `ARQUIVO_PCAP` sem argumento).

**`carregar(caminho)`**: `rdpcap(caminho)`.

**`horario(pacote)`**: `datetime.fromtimestamp(float(pacote.time)).isoformat(timespec="milliseconds")`. Gera `"2026-12-01T00:39:01.866"`, o formato que o dashboard espera.

**`extrair_pacotes(pacotes)`**: um dicionário por pacote, numerado a partir de 1 (`enumerate(pacotes, 1)`):
- `origem`/`destino`: `pacote[IP].src` e `pacote[IP].dst`;
- `protocolo`: `"TCP"` se `TCP in pacote`, `"UDP"` se `UDP in pacote`, senão `"outro"`;
- portas: `pacote[TCP].sport`/`dport` (ou `UDP`); `None` se não houver;
- `flags`: `str(pacote[TCP].flags)` (ex.: `"PA"`); `None` no UDP;
- `status_http`: pegue `bytes(pacote[TCP].payload)`; se começar com `b"HTTP/1."`, os caracteres 9 a 12 são o código (`int(payload[9:12])`); senão `None`;
- `tamanho`: `len(pacote)`.

**`resumo(pacotes, caminho)`**: `arquivo` (só o nome, `Path(caminho).name`), `inicio` e `fim` (horário do primeiro e do último), `duracao_s` (diferença de `pacote.time`, arredondada em 2 casas), `total`, `tcp`, `udp`, `outros`.

**`dns(pacotes)`**: para cada pacote com `DNS in pacote`:
- nome: `pacote[DNS].qd[0].qname.decode()` (o `qd` é uma lista);
- `qr == 0` → `tipo "consulta"`, `resposta None`;
- `qr == 1` e `rcode == 3` → `tipo "resposta"`, `resposta "NÃO EXISTE"`;
- outra resposta → o `rdata` do primeiro item de `pacote[DNS].an`, como texto.

Sem nenhum registro, devolva `{"mensagem": "Nenhuma consulta DNS observada", "registros": []}`.

**Testar:**

```bash
.venv/bin/python analise.py testes/estudo_de_caso.pcap
```

Esperado: **569 pacotes** (470 TCP, 99 UDP), 99 registros DNS, um deles `NÃO EXISTE`, e os status HTTP 200, 401 e 403. Não descarte pacotes repetidos: o total tem de dar 569.

**Para entender:** por que o status HTTP só aparece no primeiro pacote da resposta? (Dica: um pacote não é uma requisição inteira.)

---

### Etapa 5 — `analise.py`: as 4 regras (Pessoa B, ~60 linhas)

Cada alerta é um dicionário com `regra`, `descricao`, `inicio`, `fim`, `ips` (lista), `ocorrencias` e `evidencia`. A função `alertas(pacotes)` junta os de todas as regras e ordena por `inicio`.

**Linguagem:** a `descricao` termina com "comportamento a investigar". Nunca escreva ataque, invasão ou DDoS.

| Regra (`regra`) | Como detectar |
|---|---|
| `"Marcador encontrado"` | Pacotes cujo payload contém `MARCADOR.encode()`. Se houver algum: **1** alerta, com `ocorrencias` = quantos pacotes |
| `"Rajada UDP"` | Agrupe os pacotes UDP por destino `(IP, porta)` com um `defaultdict(list)` de horários. Para cada grupo, com os horários ordenados, procure um `i` em que `t[i + RAJADA_UDP_QTD - 1] - t[i] <= RAJADA_UDP_JANELA`. Achou: 1 alerta para aquele destino |
| `"Tentativas repetidas"` | Respostas com `status_http == 403`, agrupadas pelo IP de **destino** (quem recebe o 403 é o cliente). Grupo com `>= TENTATIVAS_403_QTD` respostas em até `TENTATIVAS_403_JANELA` segundos: 1 alerta |
| `"Credencial em texto claro"` | Em cada payload TCP, `re.finditer(rb"(senha\|password\|pass)=([^&\s]+)", payload)`. Um alerta por ocorrência, com o valor **mascarado** |

**`mascarar(valor)`**: duas letras de cada ponta e `****` no meio (`"teste123"` → `"te****23"`); com 4 caracteres ou menos, só `"****"`. Nunca guarde nem mostre a senha completa.

**Testar:** `.venv/bin/python analise.py` com o `captura.pcap` da etapa 3 deve mostrar **5 alertas**:
1. Marcador encontrado, 2 ocorrências (o pedido e o eco);
2. Rajada UDP para `127.0.0.1:9001`;
3. Rajada UDP para a porta do cliente (as 15 respostas `ok`);
4. Tentativas repetidas, 3 respostas;
5. Credencial em texto claro, `senha=te****23`.

No `estudo_de_caso.pcap`, **nenhum** alerta de tentativas repetidas (só há um 403). Lá a senha vem em JSON (`"senha": "..."`), então esta versão simples não a detecta. Tudo bem: o que conta é a captura de vocês.

**Para entender:** por que a rajada gera 2 alertas? O que é uma janela deslizante?

---

### Etapa 6 — `api.py` (Pessoa B, ~25 linhas)

- `app = FastAPI()`.
- Ao iniciar, **uma vez**: leia o caminho de `os.environ.get("PCAP", ARQUIVO_PCAP)`, carregue os pacotes e calcule resumo, pacotes, DNS e alertas, guardando num dicionário.
- Quatro rotas `@app.get`: `/resumo`, `/pacotes`, `/dns` e `/alertas`, cada uma devolvendo sua parte.
- **Por último**, monte o dashboard: `app.mount("/", StaticFiles(directory="dashboard", html=True))`. Se vier antes, o `/` engole as rotas.

**Testar:**

```bash
.venv/bin/python -m uvicorn api:app --port 8080
```

- `curl http://127.0.0.1:8080/alertas` devolve JSON;
- `http://127.0.0.1:8080/` abre o dashboard com os 5 alertas;
- `http://127.0.0.1:8080/docs` mostra a documentação automática.

Para analisar outro arquivo: `PCAP=testes/estudo_de_caso.pcap .venv/bin/python -m uvicorn api:app --port 8080`.

**Para entender:** por que a API não usa a porta 8000? Por que o dashboard não precisa de CORS?

---

### Etapa 7 — Integração (juntos)

1. Gerar o `captura.pcap` final (etapa 3) e versioná-lo.
2. Conferir no dashboard: 5 alertas, cerca de 126 pacotes.
3. Atualizar o `README.md` (o do repositório anterior serve de base: os comandos são os mesmos).
4. Conferir os números dos slides com a captura nova.
5. Ensaiar, cronometrando 10 minutos.

---

## 4. Contrato JSON (o que o dashboard espera)

Os horários são texto no formato `"2026-12-01T00:39:01.866"`. Campos sem valor usam `null` (`None` no Python).

**`GET /resumo`**

```json
{"arquivo": "captura.pcap", "inicio": "2026-12-01T00:39:01.866", "fim": "2026-12-01T00:39:13.900",
 "duracao_s": 12.03, "total": 126, "tcp": 94, "udp": 32, "outros": 0}
```

**`GET /pacotes`** (lista)

```json
[{"n": 1, "horario": "2026-12-01T00:39:01.866", "origem": "127.0.0.1", "destino": "127.0.0.1",
  "protocolo": "TCP", "porta_origem": 64122, "porta_destino": 9000, "flags": "S",
  "status_http": null, "tamanho": 68}]
```

**`GET /dns`**

```json
{"mensagem": "Nenhuma consulta DNS observada", "registros": []}
```

Com DNS, cada registro: `{"horario", "origem", "destino", "tipo": "consulta" ou "resposta", "nome", "resposta"}`, e `mensagem` vale `null`.

**`GET /alertas`** (lista)

```json
[{"regra": "Tentativas repetidas",
  "descricao": "Tentativas repetidas de acesso a recurso restrito — comportamento a investigar",
  "inicio": "2026-12-01T00:39:10.895", "fim": "2026-12-01T00:39:10.898",
  "ips": ["127.0.0.1"], "ocorrencias": 3,
  "evidencia": "3 respostas HTTP 403 para 127.0.0.1 em 0,002 s"}]
```

---

## 5. Para a apresentação

O PDF pede três pontos:
- **um fato observado:** "3 respostas HTTP 403 para 127.0.0.1 em 0,002 s";
- **a interpretação do sistema:** "tentativas repetidas, comportamento a investigar";
- **algo que a captura não permite concluir:** a intenção de quem fez os pedidos.

Limitação que deve aparecer: a análise é **pacote a pacote**, e uma mensagem pode estar dividida em vários segmentos TCP.
