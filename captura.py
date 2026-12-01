from datetime import datetime  # para mostrar os horários de início e fim

from scapy.all import conf, sniff, wrpcap  # captura e gravação de pacotes

from config import ARQUIVO_PCAP, DURACAO_CAPTURA, PORTA_HTTP, PORTA_TCP, PORTA_UDP

# Filtro BPF: só os pacotes TCP/UDP das portas do laboratório.
# Sem ele, entra o tráfego de outros programas que usam o loopback (editor, navegador).
FILTRO = f"(tcp or udp) and (port {PORTA_HTTP} or port {PORTA_TCP} or port {PORTA_UDP})"

# Interface de loopback (lo0 no macOS, lo no Linux): todo o tráfego 127.0.0.1 passa por ela.
interface = conf.loopback_name

print(f"Capturando em {interface} por {DURACAO_CAPTURA} s (Ctrl+C encerra antes)")
print(f"Início: {datetime.now().isoformat(timespec='seconds')}")

# Grava tudo o que passar pelo filtro durante DURACAO_CAPTURA segundos.
# Com Ctrl+C, o sniff para e devolve o que já capturou.
pacotes = sniff(iface=interface, filter=FILTRO, timeout=DURACAO_CAPTURA)

print(f"Fim: {datetime.now().isoformat(timespec='seconds')}")
wrpcap(ARQUIVO_PCAP, pacotes)  # salva no formato .pcap (abre no Wireshark)
print(f"{len(pacotes)} pacotes salvos em {ARQUIVO_PCAP}")
