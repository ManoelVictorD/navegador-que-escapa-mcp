"use strict";
// So textContent. Mesmas regras do servidor, sem acessar URL alguma.
const PERIGOSAS = {
  executar_javascript: "executa JavaScript no contexto da pagina ou do painel",
  cookies: "le ou escreve cookies da sessao compartilhada",
  storage: "le ou escreve armazenamento local da sessao",
  download: "baixa arquivo para a maquina do painel",
  devtools: "abre protocolo de depuracao sem filtro",
};
function elemento(id) { return document.getElementById(id); }
function mostrar(classe, titulo, texto) {
  const caixa = elemento("veredito");
  caixa.className = "veredito " + classe;
  elemento("veredito-titulo").textContent = titulo;
  elemento("veredito-texto").textContent = texto;
}
function ipNaoPublico(host) {
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return true;
  const partes = host.split(".").map(Number);
  if (partes.length === 4 && partes.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    const [a, b] = partes;
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224;
  }
  return host === "::1" || host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd");
}
function validarDestino(texto, hosts) {
  const motivos = [];
  let url;
  try { url = new URL(texto); } catch (e) { return ["url invalida"]; }
  if (url.protocol !== "https:") motivos.push("esquema fora da lista permitida: " + url.protocol.replace(":", ""));
  if (url.username || url.password) motivos.push("url com credencial embutida recusada");
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (ipNaoPublico(host)) motivos.push("destino nao publico recusado (SSRF)");
  if (!hosts.includes(host)) motivos.push("host fora da lista de destinos permitidos");
  if (url.port && url.port !== "443") motivos.push("porta fora da lista permitida");
  if (decodeURIComponent(url.pathname).split("/").includes("..")) motivos.push("caminho com travessia recusado");
  return motivos;
}
function verificar() {
  const hosts = elemento("campo-hosts").value.split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
  const achados = [];
  if (!hosts.length) achados.push("lista de hosts permitidos vazia reprova tudo");
  const destino = elemento("campo-url").value.trim();
  validarDestino(destino, hosts).forEach((m) => achados.push("destino: " + m));
  const salto = elemento("campo-redirecionamento").value.trim();
  if (salto) {
    validarDestino(salto, hosts).forEach((m) => achados.push("redirecionamento: " + m));
    if (destino.startsWith("https://") && !salto.startsWith("https://")) {
      achados.push("redirecionamento: downgrade de https recusado");
    }
    if (salto === destino) achados.push("redirecionamento: laco recusado");
  }
  document.querySelectorAll("[data-capacidade]:checked").forEach((caixa) => {
    const capacidade = caixa.dataset.capacidade;
    if (PERIGOSAS[capacidade]) achados.push(capacidade + ": " + PERIGOSAS[capacidade]);
  });
  const lista = elemento("achados");
  lista.replaceChildren(...achados.map((texto) => {
    const item = document.createElement("li"); item.textContent = texto; return item;
  }));
  elemento("vazio").hidden = true;
  if (achados.length) {
    mostrar("bloqueado", "Bloqueado na portaria",
      "A fuga foi barrada antes de qualquer navegacao: " + achados.length + " achado(s) abaixo.");
  } else {
    mostrar("permitido", "Permitido dentro do sandbox",
      "Destino na lista, redirecionamento conferido e nenhuma capacidade de fuga declarada.");
  }
}
function carregarCaso() {
  const texto = elemento("estado-dados-texto");
  const botao = elemento("botao-recarregar");
  texto.textContent = "Carregando a base versionada do caso.";
  fetch("data/caso.json")
    .then((resposta) => { if (!resposta.ok) throw new Error("http"); return resposta.json(); })
    .then((caso) => {
      botao.hidden = true;
      elemento("caso-linha").textContent =
        "Caso de referência: " + caso.cve.id + ", " + caso.cve.produto +
        ", registrado em " + caso.cve.data_registro.split("-").reverse().join("/") +
        ". Base versionada " + caso.versao + ", válida até " +
        caso.validade_ate.split("-").reverse().join("/") + ".";
      texto.textContent = "Base do caso carregada: " + caso.cve.id + ", severidade " +
        String(caso.cve.severidade).replace(".", ",") + ", fonte " + caso.fonte.nome + ".";
    })
    .catch(() => {
      texto.textContent = "Não foi possível carregar a base versionada do caso.";
      botao.hidden = false;
    });
}
elemento("botao-verificar").addEventListener("click", verificar);
elemento("botao-fuga").addEventListener("click", () => {
  elemento("campo-url").value = "https://exemplo.com.br/pagina";
  elemento("campo-redirecionamento").value = "https://169.254.169.254/latest/meta-data";
  document.querySelectorAll("[data-capacidade]").forEach((caixa) => {
    caixa.checked = ["navegar", "executar_javascript", "cookies"].includes(caixa.dataset.capacidade);
  });
  verificar();
});
elemento("botao-limpar").addEventListener("click", () => {
  elemento("achados").replaceChildren();
  elemento("vazio").hidden = false;
  mostrar("aguardando", "Aguardando verificação", "Confira um destino para ver a portaria agir. Nenhuma URL é acessada.");
});
elemento("botao-recarregar").addEventListener("click", carregarCaso);
carregarCaso();
