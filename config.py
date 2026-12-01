"""Constantes compartilhadas por todos os scripts do monitor de tráfego."""

HOST = "127.0.0.1"

PORTA_HTTP = 8000
PORTA_TCP = 9000
PORTA_UDP = 9001
PORTA_API = 8080  # NÃO usar 8000: é do servidor HTTP do laboratório

MARCADOR = "EVENTO_SUSPEITO"

ARQUIVO_PCAP = "captura.pcap"
DURACAO_CAPTURA = 60  # segundos
INTERVALO_VOLUME = 10  # segundos, para o gráfico de volume

RAJADA_UDP_QTD = 10  # mensagens UDP...
RAJADA_UDP_JANELA = 5  # ...para o mesmo destino em até N segundos
TENTATIVAS_403_QTD = 3  # respostas 403...
TENTATIVAS_403_JANELA = 60  # ...para o mesmo cliente em até N segundos
