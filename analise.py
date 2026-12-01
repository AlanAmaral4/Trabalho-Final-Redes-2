from scapy.all import IP, TCP, UDP, rdpcap
from datetime import datetime

def carregar(caminho):
    return rdpcap(caminho)

def horario(pacote):
    instante = datetime.fromtimestamp(float(pacote.time))
    return instante.isoformat(timespec="milliseconds")

def extrair_pacotes(pacotes):

    registros = []

    for numero, pacote in enumerate(pacotes, 1):
        registro = {}
        registro["n"] = numero
        registro["horario"] = horario(pacote)
        registro["origem"] = pacote[IP].src
        registro["destino"] = pacote[IP].dst
        registro["tamanho"] = len(pacote)
        registro["flags"] = None
        registro["status_http"] = None

        if TCP in pacote:
            registro["protocolo"] = "TCP"
            registro["porta_origem"] = pacote[TCP].sport
            registro["porta_destino"] = pacote[TCP].dport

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