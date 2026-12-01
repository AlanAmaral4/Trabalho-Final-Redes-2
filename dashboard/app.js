// app.js — busca as quatro rotas da API e monta o dashboard.
// Todo texto vindo do .pcap entra na página como nó de texto (nunca innerHTML),
// para que um payload com "<script>" não seja interpretado pelo navegador.

"use strict";

// Textos da página 3 do PDF
const FLAGS = {
  S: { nome: "SYN", significado: "Pede para abrir uma conexão." },
  SA: { nome: "SYN + ACK", significado: "Aceita a conexão." },
  A: { nome: "ACK", significado: "Só confirma o que chegou; não leva dados." },
  PA: { nome: "PSH + ACK", significado: "Leva dados da aplicação (o payload)." },
  FA: { nome: "FIN + ACK", significado: "“Terminei de enviar”: encerra um sentido." },
  R: { nome: "RST", significado: "Corta a conexão de forma abrupta." },
};

const CLASSES_HTTP = {
  2: "2xx · sucesso",
  3: "3xx · redirecionamento",
  4: "4xx · erro do cliente",
  5: "5xx · erro do servidor",
};

const STATUS_HTTP = {
  200: { nome: "OK", significado: "O recurso foi entregue." },
  301: { nome: "Moved Permanently", significado: "O recurso está em outro endereço." },
  302: { nome: "Found", significado: "O recurso está em outro endereço." },
  403: { nome: "Forbidden", significado: "Existe, mas o cliente não tem permissão." },
  404: { nome: "Not Found", significado: "O recurso não existe." },
  500: { nome: "Internal Server Error", significado: "O servidor falhou ao processar." },
};

const estado = {
  pacotes: [],
  filtro: "todos",
  recorte: null, // { inicio, fim, ips, rotulo } quando um alerta é aberto
};

// ---------- Utilitários ----------

// Cria um elemento: h("td", { class: "cod" }, "texto", outroElemento)
function h(tag, atributos = {}, ...filhos) {
  const el = document.createElement(tag);
  for (const [nome, valor] of Object.entries(atributos)) {
    if (valor === null || valor === undefined || valor === false) continue;
    el.setAttribute(nome, valor === true ? "" : valor);
  }
  for (const filho of filhos.flat()) {
    if (filho === null || filho === undefined || filho === false) continue;
    el.append(filho instanceof Node ? filho : document.createTextNode(String(filho)));
  }
  return el;
}

const SVG = "http://www.w3.org/2000/svg";

function s(tag, atributos = {}) {
  const el = document.createElementNS(SVG, tag);
  for (const [nome, valor] of Object.entries(atributos)) el.setAttribute(nome, valor);
  return el;
}

// "2026-11-30T23:54:22.697" -> "23:54:22.697" (sem converter fuso horário)
function hora(iso, comMs = true) {
  const parte = iso.slice(11);
  return comMs ? parte : parte.slice(0, 8);
}

function data(iso) {
  const [ano, mes, dia] = iso.slice(0, 10).split("-");
  return `${dia}/${mes}/${ano}`;
}

function segundos(valor) {
  return valor.toLocaleString("pt-BR", { maximumFractionDigits: 2 }) + " s";
}

function numero(valor) {
  return valor.toLocaleString("pt-BR");
}

function endereco(ip, porta) {
  return porta === null || porta === undefined ? ip : `${ip}:${porta}`;
}

async function buscar(rota) {
  const resposta = await fetch(rota);
  if (!resposta.ok) throw new Error(`${rota} respondeu ${resposta.status}`);
  return resposta.json();
}

// ---------- Visão geral ----------

function mostrarResumo(resumo) {
  document.getElementById("captura").textContent =
    `${resumo.arquivo}, capturado em ${data(resumo.inicio)} das ` +
    `${hora(resumo.inicio, false)} às ${hora(resumo.fim, false)}`;

  const itens = [
    ["Pacotes", numero(resumo.total), ""],
    ["TCP", numero(resumo.tcp), "tcp"],
    ["UDP", numero(resumo.udp), "udp"],
    ["Duração", segundos(resumo.duracao_s), ""],
  ];
  if (resumo.outros) itens.push(["Outros protocolos", numero(resumo.outros), ""]);

  document.getElementById("numeros").replaceChildren(
    ...itens.map(([rotulo, valor, classe]) =>
      h("div", { class: classe || null }, h("dt", {}, rotulo), h("dd", {}, valor)),
    ),
  );
}

// Agrupa os números dos alertas que ficariam sobrepostos na linha do tempo.
// "limite" é a distância mínima, em % da largura, entre dois rótulos.
function agruparMarcadores(posicoes, limite) {
  const grupos = [];
  for (const { numero: n, x } of posicoes) {
    const ultimo = grupos.at(-1);
    if (ultimo && x - ultimo.x < limite) {
      ultimo.numeros.push(n);
    } else {
      grupos.push({ x, numeros: [n] });
    }
  }
  return grupos;
}

function mostrarLinhaDoTempo(resumo, pacotes, alertas) {
  const inicio = Date.parse(resumo.inicio);
  const total = Math.max(Date.parse(resumo.fim) - inicio, 1);
  const posicao = (iso) => ((Date.parse(iso) - inicio) / total) * 1000;

  const svg = s("svg", {
    class: "trilho",
    viewBox: "0 0 1000 100",
    preserveAspectRatio: "none",
    role: "img",
    "aria-label": `Linha do tempo com ${pacotes.length} pacotes e ${alertas.length} períodos com alerta`,
  });

  // Faixas de alerta por baixo dos traços
  for (const alerta of alertas) {
    const x1 = posicao(alerta.inicio);
    const largura = Math.max(posicao(alerta.fim) - x1, 6);
    svg.append(s("rect", { class: "faixa", x: x1 - 3, y: 0, width: largura, height: 100 }));
  }
  svg.append(s("line", { class: "divisoria", x1: 0, x2: 1000, y1: 50, y2: 50 }));

  for (const p of pacotes) {
    const udp = p.protocolo === "UDP";
    const rst = p.flags && p.flags.includes("R");
    const classe = ["traco", udp ? "udp" : p.protocolo === "TCP" ? "" : "outro", rst ? "rst" : ""]
      .filter(Boolean)
      .join(" ");
    svg.append(
      s("rect", {
        class: classe,
        x: posicao(p.horario) - 0.9,
        y: udp ? 58 : 8,
        width: 1.8,
        height: 34,
      }),
    );
  }

  const area = document.getElementById("linha-tempo");
  const limite = (48 / Math.max(area.clientWidth - 70, 200)) * 100; // ~48 px por rótulo
  const posicoes = alertas.map((a, i) => ({ numero: i + 1, x: posicao(a.inicio) / 10 }));
  const marcadores = h(
    "div",
    { class: "marcadores", "aria-hidden": "true" },
    agruparMarcadores(posicoes, limite).map((g) =>
      h("span", { class: "marcador", style: `left: ${g.x}%` }, g.numeros.join(", ")),
    ),
  );

  const passos = 4;
  const eixo = h(
    "div",
    { class: "eixo", "aria-hidden": "true" },
    Array.from({ length: passos + 1 }, (_, i) => {
      const instante = new Date(inicio + (total * i) / passos);
      const texto = instante.toTimeString().slice(0, 8);
      return h("span", { style: `left: ${(i / passos) * 100}%` }, texto);
    }),
  );

  const nomes = h(
    "div",
    { class: "faixas-nome", "aria-hidden": "true" },
    h("span", { class: "tcp" }, "TCP"),
    h("span", { class: "udp" }, "UDP"),
  );

  area.replaceChildren(marcadores, nomes, svg, eixo);
}

// ---------- Alertas ----------

function mostrarAlertas(alertas) {
  const lista = document.getElementById("lista-alertas");
  if (!alertas.length) {
    lista.replaceWith(
      h("p", { class: "vazio" }, "Nenhuma regra disparou nesta captura."),
    );
    return;
  }

  lista.replaceChildren(
    ...alertas.map((alerta, i) => {
      const periodo =
        alerta.inicio === alerta.fim
          ? hora(alerta.inicio)
          : `${hora(alerta.inicio)} a ${hora(alerta.fim)}`;

      const botao = h("button", { type: "button" }, "Ver os pacotes deste período");
      botao.addEventListener("click", () => {
        estado.recorte = {
          inicio: alerta.inicio,
          fim: alerta.fim,
          ips: alerta.ips,
          rotulo: `alerta ${i + 1} (${alerta.regra})`,
        };
        mostrarPacotes();
        document.getElementById("comunicacoes").scrollIntoView();
        document.getElementById("limpar-recorte").focus({ preventScroll: true });
      });

      return h(
        "li",
        { class: "alerta" },
        h("span", { class: "alerta-numero", "aria-hidden": "true" }, i + 1),
        h("h3", {}, alerta.regra),
        h("p", { class: "alerta-descricao" }, alerta.descricao),
        h(
          "div",
          {},
          h(
            "dl",
            { class: "alerta-dados" },
            h("div", {}, h("dt", {}, "Período"), h("dd", { class: "cod" }, periodo)),
            h("div", {}, h("dt", {}, "IPs envolvidos"), h("dd", { class: "cod" }, alerta.ips.join(", "))),
            h("div", {}, h("dt", {}, "Ocorrências"), h("dd", {}, numero(alerta.ocorrencias))),
          ),
          h("p", { class: "evidencia" }, alerta.evidencia),
          botao,
        ),
      );
    }),
  );
}

// ---------- Comunicações ----------

function celulaFlag(flags) {
  if (!flags) return h("td", {}, "");
  const info = FLAGS[flags];
  const etiqueta = h(
    "span",
    { class: `etiqueta flag-${flags}`, title: info ? info.nome : null },
    flags,
  );
  if (!info) return h("td", {}, etiqueta);
  return h("td", {}, etiqueta, h("span", { class: "significado" }, `${info.nome}: ${info.significado}`));
}

function celulaHttp(status) {
  if (!status) return h("td", {}, "");
  const classe = Math.floor(status / 100);
  const info = STATUS_HTTP[status];
  const nome = info ? `${status} ${info.nome}` : String(status);
  const textoClasse = CLASSES_HTTP[classe] || "";
  return h(
    "td",
    {},
    h("span", { class: `etiqueta http-${classe}` }, nome),
    h(
      "span",
      { class: "significado" },
      info ? `${textoClasse}. ${info.significado}` : textoClasse,
    ),
  );
}

function linhaPacote(p) {
  const protocolo = p.protocolo === "outro" ? "Outro" : p.protocolo;
  return h(
    "tr",
    { class: p.flags && p.flags.includes("R") ? "com-rst" : null },
    h("td", { class: "numero" }, p.n),
    h("td", { class: "cod" }, hora(p.horario)),
    h("td", { class: "cod" }, endereco(p.origem, p.porta_origem)),
    h("td", { class: "cod" }, endereco(p.destino, p.porta_destino)),
    h("td", {}, h("span", { class: `protocolo ${p.protocolo.toLowerCase()}` }, protocolo)),
    celulaFlag(p.flags),
    celulaHttp(p.status_http),
    h("td", { class: "numero" }, `${numero(p.tamanho)} B`),
  );
}

function filtrarPacotes() {
  const { filtro, recorte } = estado;
  return estado.pacotes.filter((p) => {
    if (filtro === "HTTP" && !p.status_http) return false;
    if ((filtro === "TCP" || filtro === "UDP") && p.protocolo !== filtro) return false;
    if (recorte) {
      // Horários no mesmo formato ISO: comparar texto é comparar tempo
      if (p.horario < recorte.inicio || p.horario > recorte.fim) return false;
      if (!recorte.ips.includes(p.origem) && !recorte.ips.includes(p.destino)) return false;
    }
    return true;
  });
}

function mostrarPacotes() {
  const visiveis = filtrarPacotes();
  const corpo = document.getElementById("corpo-pacotes");

  if (visiveis.length) {
    corpo.replaceChildren(...visiveis.map(linhaPacote));
  } else {
    corpo.replaceChildren(
      h("tr", {}, h("td", { colspan: 8 }, "Nenhum pacote com esse filtro. Escolha outro acima.")),
    );
  }

  const quadro = document.getElementById("recorte");
  if (estado.recorte) {
    const r = estado.recorte;
    document.getElementById("recorte-texto").textContent =
      `Mostrando o período do ${r.rotulo}: ${hora(r.inicio)} a ${hora(r.fim)}.`;
    quadro.hidden = false;
  } else {
    quadro.hidden = true;
  }

  document.getElementById("contagem").textContent =
    visiveis.length === estado.pacotes.length
      ? `${numero(visiveis.length)} pacotes`
      : `${numero(visiveis.length)} de ${numero(estado.pacotes.length)} pacotes`;
}

function prepararFiltros() {
  const botoes = document.querySelectorAll("[data-filtro]");
  for (const botao of botoes) {
    botao.addEventListener("click", () => {
      estado.filtro = botao.dataset.filtro;
      for (const b of botoes) b.setAttribute("aria-pressed", String(b === botao));
      mostrarPacotes();
    });
  }
  document.getElementById("limpar-recorte").addEventListener("click", () => {
    estado.recorte = null;
    mostrarPacotes();
    document.querySelector('[data-filtro][aria-pressed="true"]').focus();
  });
}

// ---------- DNS ----------

function mostrarDns(dns) {
  const area = document.getElementById("conteudo-dns");
  if (!dns.registros.length) {
    area.replaceChildren(
      h(
        "p",
        { class: "vazio" },
        `${dns.mensagem}. O tráfego desta captura usa endereços IP diretamente, sem resolver nomes.`,
      ),
    );
    return;
  }

  const linhas = dns.registros.map((r) => {
    let resposta = "";
    if (r.resposta === "NÃO EXISTE") {
      resposta = h("span", { class: "etiqueta inexistente" }, "Nome não existe (NXDOMAIN)");
    } else if (r.resposta) {
      resposta = h("span", { class: "cod" }, r.resposta);
    }
    return h(
      "tr",
      {},
      h("td", { class: "cod" }, hora(r.horario)),
      h("td", {}, r.tipo === "consulta" ? "Consulta" : "Resposta"),
      h("td", { class: "cod" }, r.nome),
      h("td", {}, resposta),
      h("td", { class: "cod" }, `${r.origem} → ${r.destino}`),
    );
  });

  area.replaceChildren(
    h("p", { class: "contagem" }, `${numero(dns.registros.length)} mensagens DNS`),
    h(
      "div",
      { class: "tabela-rolagem", tabindex: "0", "aria-label": "Tabela DNS, role para ver mais" },
      h(
        "table",
        { class: "tabela" },
        h(
          "thead",
          {},
          h(
            "tr",
            {},
            ["Horário", "Tipo", "Nome consultado", "Resposta", "De → para"].map((t) =>
              h("th", { scope: "col" }, t),
            ),
          ),
        ),
        h("tbody", {}, linhas),
      ),
    ),
  );
}

// ---------- Início ----------

function mostrarFalha(erro) {
  document.getElementById("captura").textContent = "A análise não foi carregada.";
  document.querySelector("nav").hidden = true; // as seções não existem sem os dados
  document.getElementById("conteudo").replaceChildren(
    h(
      "section",
      { class: "falha" },
      h("h2", {}, "A API não respondeu"),
      h(
        "p",
        {},
        "O dashboard lê os dados da API. Inicie-a na pasta do projeto e recarregue esta página:",
      ),
      h("pre", {}, ".venv/bin/python -m uvicorn api:app --port 8080"),
      h("p", { class: "nota" }, `Detalhe: ${erro.message}`),
    ),
  );
}

async function iniciar() {
  try {
    const [resumo, pacotes, dns, alertas] = await Promise.all(
      ["/resumo", "/pacotes", "/dns", "/alertas"].map(buscar),
    );
    estado.pacotes = pacotes;
    mostrarResumo(resumo);
    mostrarLinhaDoTempo(resumo, pacotes, alertas);
    mostrarAlertas(alertas);
    prepararFiltros();
    mostrarPacotes();
    mostrarDns(dns);
  } catch (erro) {
    mostrarFalha(erro);
  }
}

iniciar();
