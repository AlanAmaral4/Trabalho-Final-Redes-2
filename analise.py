import re  # expressões regulares, para achar "senha=..." no payload
import sys  # sys.argv: argumentos passados na linha de comando
from collections import defaultdict  # dicionário que cria a lista vazia sozinho
from datetime import datetime
from pathlib import Path  # Path(caminho).name pega só o nome do arquivo

from scapy.all import DNS, IP, TCP, UDP, rdpcap

from config import (
    ARQUIVO_PCAP,  # "captura.pcap", o arquivo padrão
    MARCADOR,  # "EVENTO_SUSPEITO"
    RAJADA_UDP_JANELA,  # 5 segundos
    RAJADA_UDP_QTD,  # 10 datagramas
    TENTATIVAS_403_JANELA,  # 60 segundos
    TENTATIVAS_403_QTD,  # 3 respostas 403
)


def carregar(caminho):
    """Lê um arquivo .pcap e devolve a lista de pacotes.

    caminho: caminho do arquivo, por exemplo "captura.pcap".
    """
    # rdpcap lê o arquivo .pcap e devolve a lista de pacotes
    return rdpcap(caminho)


def horario(pacote):
    """Devolve o instante em que o pacote foi capturado, como texto.

    O formato é "2026-12-01T00:39:01.866" (data, hora e milissegundos),
    que é o que o dashboard espera.
    """
    # pacote.time é o instante da captura em segundos desde 1970 (timestamp)
    instante = datetime.fromtimestamp(float(pacote.time))
    # Texto no formato "2026-12-01T00:39:01.866", o que o dashboard espera
    return instante.isoformat(timespec="milliseconds")


def extrair_pacotes(pacotes):
    """Transforma cada pacote num dicionário com os dados principais.

    Para cada pacote: número (a partir de 1), horário, IPs de origem e
    destino, protocolo (TCP, UDP ou outro), portas, flags TCP, status HTTP
    (só nas respostas HTTP) e tamanho. É o que a rota /pacotes devolve.
    Nenhum pacote é descartado, nem os repetidos.
    """
    registros = []

    # enumerate(..., 1) numera os pacotes a partir de 1, como no Wireshark
    for numero, pacote in enumerate(pacotes, 1):
        registro = {}
        registro["n"] = numero
        registro["horario"] = horario(pacote)
        registro["origem"] = pacote[IP].src
        registro["destino"] = pacote[IP].dst
        registro["tamanho"] = len(pacote)
        # Valores padrão: só o TCP muda flags e status_http
        registro["flags"] = None
        registro["status_http"] = None

        if TCP in pacote:
            registro["protocolo"] = "TCP"
            registro["porta_origem"] = pacote[TCP].sport
            registro["porta_destino"] = pacote[TCP].dport
            # Flags do TCP como texto: "S" (SYN), "SA" (SYN+ACK), "PA" (PUSH+ACK)...
            registro["flags"] = str(pacote[TCP].flags)

            # Payload = os dados que vêm depois do cabeçalho TCP, em bytes
            payload = bytes(pacote[TCP].payload)
            # Uma resposta HTTP começa com "HTTP/1.1 403 Forbidden".
            # Olhamos o conteúdo, não a porta: é o payload que diz se é resposta HTTP
            if payload.startswith(b"HTTP/1."):
                # Posições 9, 10 e 11 são os 3 dígitos do código ("403")
                registro["status_http"] = int(payload[9:12])

        elif UDP in pacote:
            registro["protocolo"] = "UDP"
            registro["porta_origem"] = pacote[UDP].sport
            registro["porta_destino"] = pacote[UDP].dport

        else:
            registro["protocolo"] = "outro"
            registro["porta_origem"] = None
            registro["porta_destino"] = None

        registros.append(registro)
    return registros


def resumo(pacotes, caminho):
    """Devolve um resumo da captura inteira (rota /resumo).

    Inclui o nome do arquivo, o horário do primeiro e do último pacote,
    a duração em segundos e quantos pacotes há no total e por protocolo.
    """
    primeiro = pacotes[0]
    ultimo = pacotes[-1]  # índice -1 é o último item da lista

    # Contadores de cada protocolo, começando em zero
    tcp = 0
    udp = 0
    outros = 0
    for pacote in pacotes:
        if TCP in pacote:
            tcp += 1
        elif UDP in pacote:
            udp += 1
        else:
            outros += 1

    return {
        "arquivo": Path(caminho).name,  # "testes/x.pcap" vira "x.pcap"
        "inicio": horario(primeiro),
        "fim": horario(ultimo),
        # Diferença em segundos entre o último e o primeiro, com 2 casas
        "duracao_s": round(float(ultimo.time - primeiro.time), 2),
        "total": len(pacotes),
        "tcp": tcp,
        "udp": udp,
        "outros": outros,
    }


def dns(pacotes):
    """Lista as consultas e respostas DNS da captura (rota /dns).

    Cada registro diz se é consulta ou resposta, o nome pesquisado e,
    nas respostas, o endereço encontrado ou "NÃO EXISTE". Sem nenhum
    pacote DNS, devolve só uma mensagem avisando.
    """
    registros = []

    for pacote in pacotes:
        # Só interessam os pacotes que têm a camada DNS
        if DNS not in pacote:
            continue

        camada = pacote[DNS]
        # qd é a lista de perguntas; o nome vem em bytes, decode() vira texto
        nome = camada.qd[0].qname.decode()

        if camada.qr == 0:
            # qr = 0: é uma consulta (pergunta), ainda sem resposta
            tipo = "consulta"
            resposta = None
        elif camada.rcode == 3:
            # qr = 1 e rcode = 3 (NXDOMAIN): o nome não existe
            tipo = "resposta"
            resposta = "NÃO EXISTE"
        else:
            # Resposta normal: an é a lista de respostas; pegamos o dado da primeira
            tipo = "resposta"
            resposta = str(camada.an[0].rdata)  # ex.: "203.0.113.70"

        registros.append(
            {
                "horario": horario(pacote),
                "origem": pacote[IP].src,
                "destino": pacote[IP].dst,
                "tipo": tipo,
                "nome": nome,
                "resposta": resposta,
            }
        )

    # Lista vazia: o dashboard mostra a mensagem no lugar da tabela
    if not registros:
        return {"mensagem": "Nenhuma consulta DNS observada", "registros": []}
    return {"mensagem": None, "registros": registros}


# ---------------------------------------------------------------------------
# Etapa 5: as 4 regras de alerta
# ---------------------------------------------------------------------------


def payload(pacote):
    """Devolve os dados (payload) do pacote em bytes, depois do cabeçalho TCP ou UDP.

    Pacote sem TCP nem UDP devolve b"" (bytes vazios), para que as regras
    possam procurar texto em qualquer pacote sem dar erro.
    """
    if TCP in pacote:
        return bytes(pacote[TCP].payload)
    if UDP in pacote:
        return bytes(pacote[UDP].payload)
    return b""


def mascarar(valor):
    """Esconde o meio de uma senha: "teste123" vira "te****23".

    Com 4 caracteres ou menos, devolve só "****" (mostrar as pontas
    entregaria quase a senha inteira). A senha completa nunca é guardada.
    """
    if len(valor) <= 4:
        return "****"
    # valor[:2] = 2 primeiros caracteres; valor[-2:] = 2 últimos
    return valor[:2] + "****" + valor[-2:]


def segundos(numero):
    """Formata segundos com 3 casas e vírgula, como se escreve em português: 0,002."""
    return f"{numero:.3f}".replace(".", ",")


def criar_alerta(regra, descricao, primeiro, ultimo, ips, ocorrencias, evidencia):
    """Monta o dicionário de um alerta no formato que o dashboard espera.

    primeiro e ultimo são pacotes: deles saem os horários de início e fim.
    """
    return {
        "regra": regra,
        "descricao": descricao,
        "inicio": horario(primeiro),
        "fim": horario(ultimo),
        "ips": ips,
        "ocorrencias": ocorrencias,
        "evidencia": evidencia,
    }


def achar_rajada(grupo, quantidade, janela):
    """Procura `quantidade` pacotes do grupo dentro de `janela` segundos.

    É a janela deslizante: olhamos cada pacote i e o pacote que está
    `quantidade - 1` posições à frente. Se a distância de tempo entre os
    dois for no máximo `janela`, há pelo menos `quantidade` pacotes nesse
    intervalo. Os pacotes já estão em ordem de captura (do mais antigo ao
    mais novo).

    Devolve os pacotes da janela (do pacote i até `janela` segundos depois)
    ou uma lista vazia se não achar. Assim um pacote isolado, de antes,
    não entra no alerta.
    """
    # Se i passar desse limite, não sobram pacotes suficientes à frente
    for i in range(len(grupo) - quantidade + 1):
        inicio = grupo[i].time
        fim = grupo[i + quantidade - 1].time
        if fim - inicio <= janela:
            # Achou: pega, a partir de i, todos os pacotes que cabem na janela
            return [p for p in grupo[i:] if p.time - inicio <= janela]
    return []


def regra_marcador(pacotes):
    """Regra 1: pacotes cujo payload contém o MARCADOR.

    Gera no máximo 1 alerta, com o número de pacotes encontrados.
    """
    encontrados = []
    for pacote in pacotes:
        # MARCADOR é texto; o payload é bytes, então comparamos com encode()
        if MARCADOR.encode() in payload(pacote):
            encontrados.append(pacote)

    if not encontrados:
        return []  # nenhum pacote: nenhum alerta

    # set() junta os IPs sem repetir; sorted() devolve uma lista em ordem
    ips = sorted(set(p[IP].src for p in encontrados) | set(p[IP].dst for p in encontrados))
    alerta = criar_alerta(
        "Marcador encontrado",
        f"Pacotes com o marcador {MARCADOR} — comportamento a investigar",
        encontrados[0],
        encontrados[-1],
        ips,
        len(encontrados),
        f"{len(encontrados)} pacotes com o texto {MARCADOR}",
    )
    return [alerta]


def regra_rajada_udp(pacotes):
    """Regra 2: muitos datagramas UDP para o mesmo destino em pouco tempo.

    Agrupa os pacotes UDP por destino (IP, porta). Se um grupo tiver
    RAJADA_UDP_QTD pacotes em até RAJADA_UDP_JANELA segundos, gera
    1 alerta para aquele destino.
    """
    # Chave: (IP de destino, porta de destino). Valor: lista de pacotes.
    # O defaultdict(list) cria a lista vazia na primeira vez que a chave aparece.
    grupos = defaultdict(list)
    for pacote in pacotes:
        if UDP in pacote:
            destino = (pacote[IP].dst, pacote[UDP].dport)
            grupos[destino].append(pacote)

    alertas = []
    # .items() percorre as duplas (chave, valor) do dicionário
    for (ip, porta), grupo in grupos.items():
        rajada = achar_rajada(grupo, RAJADA_UDP_QTD, RAJADA_UDP_JANELA)
        if rajada:  # lista vazia conta como False: sem rajada, sem alerta
            duracao = float(rajada[-1].time - rajada[0].time)
            alertas.append(
                criar_alerta(
                    "Rajada UDP",
                    f"Muitos datagramas UDP para {ip}:{porta} em pouco tempo — comportamento a investigar",
                    rajada[0],
                    rajada[-1],
                    [ip],
                    len(rajada),
                    f"{len(rajada)} datagramas UDP para {ip}:{porta} em {segundos(duracao)} s",
                )
            )
    return alertas


def regra_tentativas_403(pacotes):
    """Regra 3: várias respostas HTTP 403 para o mesmo cliente.

    Agrupa as respostas 403 pelo IP de DESTINO (quem recebe o 403 é o
    cliente que tentou acessar). Grupo com TENTATIVAS_403_QTD respostas
    em até TENTATIVAS_403_JANELA segundos gera 1 alerta.
    """
    grupos = defaultdict(list)
    for pacote in pacotes:
        dados = payload(pacote)
        # Resposta HTTP com o código 403 nas posições 9 a 11 ("HTTP/1.0 403 ...")
        if dados.startswith(b"HTTP/1.") and dados[9:12] == b"403":
            grupos[pacote[IP].dst].append(pacote)

    alertas = []
    for ip, grupo in grupos.items():
        tentativas = achar_rajada(grupo, TENTATIVAS_403_QTD, TENTATIVAS_403_JANELA)
        if tentativas:
            duracao = float(tentativas[-1].time - tentativas[0].time)
            alertas.append(
                criar_alerta(
                    "Tentativas repetidas",
                    "Tentativas repetidas de acesso a recurso restrito — comportamento a investigar",
                    tentativas[0],
                    tentativas[-1],
                    [ip],
                    len(tentativas),
                    f"{len(tentativas)} respostas HTTP 403 para {ip} em {segundos(duracao)} s",
                )
            )
    return alertas


def regra_credencial(pacotes):
    """Regra 4: senha enviada sem criptografia (ex.: "senha=teste123" na URL).

    Gera 1 alerta por ocorrência, sempre com o valor MASCARADO.
    """
    # rb"..." é um padrão de bytes. Grupo 1: o nome do campo.
    # Grupo 2: o valor, até o próximo "&" ou espaço ([^&\s]+).
    padrao = rb"(senha|password|pass)=([^&\s]+)"

    alertas = []
    for pacote in pacotes:
        if TCP not in pacote:
            continue
        # finditer devolve cada trecho do payload que casou com o padrão
        for achado in re.finditer(padrao, payload(pacote)):
            campo = achado.group(1).decode()  # ex.: "senha"
            valor = mascarar(achado.group(2).decode())  # ex.: "te****23"
            alertas.append(
                criar_alerta(
                    "Credencial em texto claro",
                    "Credencial enviada sem criptografia — comportamento a investigar",
                    pacote,
                    pacote,
                    sorted({pacote[IP].src, pacote[IP].dst}),
                    1,
                    f"{campo}={valor} de {pacote[IP].src} para {pacote[IP].dst}",
                )
            )
    return alertas


def alertas(pacotes):
    """Junta os alertas das 4 regras, em ordem de início (rota /alertas)."""
    todos = (
        regra_marcador(pacotes)
        + regra_rajada_udp(pacotes)
        + regra_tentativas_403(pacotes)
        + regra_credencial(pacotes)
    )
    # Ordena pelo campo "inicio" de cada alerta. Como o horário está no
    # formato "2026-12-01T00:39:01.866", a ordem do texto é a ordem do tempo.
    todos.sort(key=lambda alerta: alerta["inicio"])
    return todos


# Este bloco só roda quando executamos "python analise.py ...".
# Quando o api.py faz "import analise", ele é ignorado (nada é impresso).
if __name__ == "__main__":
    # sys.argv[0] é o nome do script; sys.argv[1] seria o arquivo passado
    if len(sys.argv) > 1:
        caminho = sys.argv[1]
    else:
        caminho = ARQUIVO_PCAP

    pacotes = carregar(caminho)
    print("Resumo:", resumo(pacotes, caminho))

    lista = extrair_pacotes(pacotes)
    # set() junta os status sem repetir; tiramos o None (pacotes sem status)
    status = set(p["status_http"] for p in lista) - {None}
    print("Status HTTP encontrados:", sorted(status))

    resultado_dns = dns(pacotes)
    print("Registros DNS:", len(resultado_dns["registros"]))
    for registro in resultado_dns["registros"]:
        if registro["resposta"] == "NÃO EXISTE":
            print("  Nome inexistente:", registro["nome"])

    lista_alertas = alertas(pacotes)
    print("Alertas:", len(lista_alertas))
    # enumerate(..., 1) numera os alertas a partir de 1
    for numero, alerta in enumerate(lista_alertas, 1):
        print(f"  {numero}. {alerta['regra']}: {alerta['evidencia']}")
