import http.server
import os

from config import HOST, PORTA_HTTP


# Handler próprio: herda tudo do servidor de arquivos e muda só o GET.
class Handler(http.server.SimpleHTTPRequestHandler):
    # Chamado a cada pedido GET. self.path é o caminho   pedido (ex.: "/admin")
    def do_GET(self):
        if self.path == "/admin":
            # O recurso existe, mas o cliente não tem permissão: 403 Forbidden.
            self.send_error(403)

        elif self.path.startswith("/login"):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"login recebido\n")

        else:
            # Qualquer outro caminho: comportamento normal da classe mãe (entregar o arquivo).
            super().do_GET()


os.chdir("public")
servidor = http.server.ThreadingHTTPServer((HOST, PORTA_HTTP), Handler)
print(f"HTTP em {HOST}:{PORTA_HTTP}")
servidor.serve_forever()
