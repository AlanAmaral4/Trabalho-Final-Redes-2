import os  # os.environ: variáveis de ambiente (ex.: PCAP=outro.pcap)

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles  # entrega arquivos prontos (html, css, js)

import analise  # as funções de extração e as regras de alerta
from config import ARQUIVO_PCAP  # "captura.pcap", o arquivo padrão

app = FastAPI(title="Monitor de tráfego")

# Arquivo a analisar: se a variável de ambiente PCAP existir, usa ela;
# senão, usa o captura.pcap. Ex.: PCAP=testes/estudo_de_caso.pcap
caminho = os.environ.get("PCAP", ARQUIVO_PCAP)

# Tudo é calculado UMA vez, quando a API inicia. Cada rota só devolve
# o resultado já pronto, sem reler o .pcap a cada pedido.
pacotes = analise.carregar(caminho)
dados = {
    "resumo": analise.resumo(pacotes, caminho),
    "pacotes": analise.extrair_pacotes(pacotes),
    "dns": analise.dns(pacotes),
    "alertas": analise.alertas(pacotes),
}


# @app.get("/resumo") liga a função ao caminho: um GET em /resumo chama
# a função, e o FastAPI transforma o dicionário devolvido em JSON.
@app.get("/resumo")
def rota_resumo():
    """Resumo da captura: arquivo, início, fim, duração e totais por protocolo."""
    return dados["resumo"]


@app.get("/pacotes")
def rota_pacotes():
    """Lista de todos os pacotes, um dicionário por pacote."""
    return dados["pacotes"]


@app.get("/dns")
def rota_dns():
    """Consultas e respostas DNS (ou a mensagem de que não houve nenhuma)."""
    return dados["dns"]


@app.get("/alertas")
def rota_alertas():
    """Alertas das 4 regras, em ordem de início."""
    return dados["alertas"]


# POR ÚLTIMO: o dashboard em "/". O mount("/") responde a qualquer caminho;
# se viesse antes das rotas, um GET em /alertas procuraria um arquivo
# "alertas" na pasta dashboard/ e daria 404. html=True faz "/" abrir o index.html.
app.mount("/", StaticFiles(directory="dashboard", html=True))
