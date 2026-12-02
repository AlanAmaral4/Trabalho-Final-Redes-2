import sys  # sys.argv: argumentos passados na linha de comando
from datetime import datetime
from pathlib import Path  # Path(caminho).name pega só o nome do arquivo

from scapy.all import DNS, IP, TCP, UDP, rdpcap

from config import ARQUIVO_PCAP  # "captura.pcap", o arquivo padrão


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
