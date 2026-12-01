import http.server
import os

from config import HOST, PORTA_HTTP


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


# O handler entrega os arquivos da pasta atual: assim, só o que está em public/ fica acessível.
os.chdir("public")

# "Threading": cada pedido é atendido numa thread própria.
servidor = http.server.ThreadingHTTPServer((HOST, PORTA_HTTP), Handler)
print(f"HTTP em {HOST}:{PORTA_HTTP}")
servidor.serve_forever()  # fica esperando pedidos até o Ctrl+C; nada depois daqui roda
