import socket  # sockets TCP e UDP
import time  # pausa entre os cenários
import urllib.error  # a exceção HTTPError (respostas 4xx e 5xx)
import urllib.request  # cliente HTTP pronto

from config import HOST, MARCADOR, PORTA_HTTP, PORTA_TCP, PORTA_UDP


def enviar_tcp(mensagem):
    """Abre uma conexão TCP com o eco, envia a mensagem e lê a resposta.

    mensagem: texto a enviar (ex.: "ola"). Mostra no terminal o que foi
    enviado e o que voltou.
    """
    # O "with" fecha a conexão no fim (é aí que saem os FIN).
    with socket.create_connection((HOST, PORTA_TCP)) as sock:
        sock.sendall(mensagem.encode())  # str → bytes: pela rede só passam bytes
        resposta = sock.recv(1024)
    print(f"  TCP: enviou {mensagem!r}, recebeu {resposta.decode()!r}")


def enviar_udp(mensagem):
    """Envia um datagrama UDP e espera o "ok" do servidor.

    mensagem: texto a enviar (ex.: "oi"). Mostra no terminal o que foi
    enviado e o que voltou.
    """
    # SOCK_DGRAM = UDP. Não há conexão: o destino vai em cada sendto.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(mensagem.encode(), (HOST, PORTA_UDP))
        resposta, _ = sock.recvfrom(1024)  # devolve (dados, endereço de quem respondeu)
    print(f"  UDP: enviou {mensagem!r}, recebeu {resposta.decode()!r}")


def pedir_http(caminho):
    """Faz um GET no servidor HTTP e mostra o código de status.

    caminho: o que vem depois da porta (ex.: "/admin"). Respostas de erro,
    como o 403, também são lidas e mostradas. O caminho não é impresso,
    porque pode conter senha.
    """
    url = f"http://{HOST}:{PORTA_HTTP}{caminho}"
    try:
        with urllib.request.urlopen(url) as resposta:
            resposta.read()  # lê o corpo: fechar com dados não lidos gera RST em vez de FIN
            print(f"  HTTP: {resposta.status}")
    except urllib.error.HTTPError as erro:
        # O urllib trata 4xx/5xx como exceção. Aqui o 403 é o resultado ESPERADO.
        erro.read()  # o mesmo cuidado: ler o corpo da resposta de erro
        print(f"  HTTP: {erro.code}")


print("[1] Tráfego normal: início")
enviar_tcp("ola")
enviar_udp("oi")
pedir_http("/recurso.txt")
print("[1] fim")
time.sleep(3)  # separa os cenários na captura

print("[2] Marcador: início")
enviar_tcp(f"teste {MARCADOR}")  # o eco devolve a mensagem: o marcador aparece 2 vezes
print("[2] fim")
time.sleep(3)

print("[3] Rajada UDP: início")
# Um único socket: as 15 mensagens saem da mesma porta de origem,
# então as 15 respostas "ok" também voltam para um mesmo destino.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    for i in range(15):
        sock.sendto(f"msg {i}".encode(), (HOST, PORTA_UDP))
print("  UDP: 15 mensagens enviadas")
print("[3] fim")
time.sleep(3)

print("[4] Recurso restrito: início")
for _ in range(3):
    pedir_http("/admin")  # o servidor recusa as 3 com 403
print("[4] fim")
time.sleep(3)

print("[5] Credencial: início (usuario=aluno, senha=(oculta))")
pedir_http("/login?usuario=aluno&senha=teste123")  # dados fictícios, sem criptografia
print("[5] fim")
