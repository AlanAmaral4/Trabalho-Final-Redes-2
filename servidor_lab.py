import http.server
import os
import socketserver  # servidores TCP e UDP prontos da biblioteca padrão
import threading  # para rodar mais de um servidor ao mesmo tempo

from config import HOST, PORTA_HTTP, PORTA_TCP, PORTA_UDP


# Handler próprio: herda tudo do servidor de arquivos e muda só o GET.
class Handler(http.server.SimpleHTTPRequestHandler):
    # Chamado a cada pedido GET. self.path é o caminho pedido (ex.: "/admin").
    def do_GET(self):
        if self.path == "/admin":
            # O recurso existe, mas o cliente não tem permissão: 403 Forbidden.
            self.send_error(403)

        # "Começa com" porque o caminho traz os dados depois do "?"
        # (ex.: "/login?usuario=aluno&senha=teste123").
        elif self.path.startswith("/login"):
            # Resposta montada na ordem em que viaja pela rede:
            # status, cabeçalhos, linha em branco e corpo (em bytes).
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"login recebido\n")

        else:
            # Qualquer outro caminho: comportamento normal da classe mãe (entregar o arquivo).
            super().do_GET()


# Handler do eco: devolve ao cliente exatamente o que ele mandou.
class EcoTCP(socketserver.BaseRequestHandler):
    # Chamado uma vez por conexão. self.request é o socket conectado ao cliente.
    def handle(self):
        dados = self.request.recv(1024)  # lê até 1024 bytes do que o cliente enviou
        # manda tudo de volta (sendall garante que nada fique para trás)
        self.request.sendall(dados)


# Handler do UDP: responde "ok" a cada datagrama recebido.
class RespostaUDP(socketserver.BaseRequestHandler):
    def handle(self):
        # No UDP, self.request é uma dupla: (bytes recebidos, socket do servidor).
        dados, sock = self.request
        # Sem conexão, é preciso dizer para onde vai a resposta: o endereço de quem mandou.
        sock.sendto(b"ok\n", self.client_address)


# O handler entrega os arquivos da pasta atual: assim, só o que está em public/ fica acessível.
os.chdir("public")
# Permite religar o servidor logo após um Ctrl+C, sem o erro "address already in use".
socketserver.TCPServer.allow_reuse_address = True

# "Threading": cada pedido é atendido numa thread própria.
servidor = http.server.ThreadingHTTPServer((HOST, PORTA_HTTP), Handler)
print(f"HTTP em {HOST}:{PORTA_HTTP}")

eco = socketserver.TCPServer((HOST, PORTA_TCP), EcoTCP)
# serve_forever() nunca termina: numa thread separada, o eco roda em paralelo com o HTTP.
# daemon=True faz a thread morrer junto com o programa, então o Ctrl+C encerra tudo.
threading.Thread(target=eco.serve_forever, daemon=True).start()
print(f"Eco TCP em {HOST}:{PORTA_TCP}")

# Servidor UDP na porta 9001, também numa thread, em paralelo com o eco e o HTTP.
udp = socketserver.UDPServer((HOST, PORTA_UDP), RespostaUDP)
threading.Thread(target=udp.serve_forever, daemon=True).start()
print(f"UDP em {HOST}:{PORTA_UDP}")

# Por último: o HTTP roda na thread principal e segura o programa até o Ctrl+C.
servidor.serve_forever()
