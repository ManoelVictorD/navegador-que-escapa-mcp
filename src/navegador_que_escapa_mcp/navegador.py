"""Verificador de ferramenta MCP de navegador compartilhado.

Caso de referencia conferido em 31/12/2026: CVE-2026-162819 (9.3) no
BaaRai ARTEX 0.7.2 permite escapar do sandbox por ferramentas MCP de
navegador compartilhado sem filtro e executar JavaScript no processo
do painel; CVE-2026-162831 trata de SSRF no mesmo guarda. A defesa
aqui e falha fechada: lista de destinos permitidos, validacao apos
cada redirecionamento, checagem de origem e token, e auditoria de
capacidades que reprova ferramenta capaz de sair do sandbox.
"""

from __future__ import annotations

import hmac
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

ESQUEMAS_PERMITIDOS = frozenset({"https"})
PORTAS_PERMITIDAS = frozenset({443})
MAX_REDIRECIONAMENTOS = 5
CAPACIDADES_PERIGOSAS = {
    "executar_javascript": "executa JavaScript no contexto da pagina ou do painel",
    "evaluate": "avalia expressao arbitraria no navegador",
    "script": "injeta script arbitrario",
    "cookies": "le ou escreve cookies da sessao compartilhada",
    "storage": "le ou escreve armazenamento local da sessao",
    "download": "baixa arquivo para a maquina do painel",
    "upload": "envia arquivo da maquina do painel",
    "arquivo_local": "acessa arquivo local fora do sandbox",
    "interceptar_rede": "intercepta ou reescreve trafego de rede",
    "credenciais": "acessa credencial ou token do painel",
    "devtools": "abre protocolo de depuracao sem filtro",
}
CAPACIDADES_SEGURAS = frozenset({"navegar", "ler_texto", "captura_tela", "clicar", "preencher", "rolar", "esperar"})
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


@dataclass(frozen=True)
class Politica:
    hosts_permitidos: frozenset[str] = field(default_factory=frozenset)
    permitir_subdominios: bool = False
    esquemas: frozenset[str] = ESQUEMAS_PERMITIDOS
    portas: frozenset[int] = PORTAS_PERMITIDAS
    max_redirecionamentos: int = MAX_REDIRECIONAMENTOS

    @classmethod
    def de_lista(cls, hosts: Any, permitir_subdominios: bool = False) -> Politica:
        if not isinstance(hosts, (list, tuple, set, frozenset)):
            raise ValueError("hosts_permitidos: lista de hosts obrigatoria")
        normalizados = frozenset(_normalizar_host(str(h)) for h in hosts)
        if not normalizados:
            raise ValueError("hosts_permitidos: lista vazia reprova tudo, declare ao menos um host")
        return cls(hosts_permitidos=normalizados, permitir_subdominios=permitir_subdominios)


def _normalizar_host(host: str) -> str:
    limpo = host.strip().lower().rstrip(".")
    if limpo.startswith("*."):
        limpo = limpo[2:]
    try:
        limpo = limpo.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ValueError("host invalido na lista de permitidos") from None
    if not _HOST_RE.match(limpo) and not _eh_ip(limpo):
        raise ValueError("host invalido na lista de permitidos")
    return limpo


def _eh_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _ip_publico(texto: str) -> bool:
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        return False
    return bool(ip.is_global) and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    )


def _host_na_lista(host: str, politica: Politica) -> bool:
    if host in politica.hosts_permitidos:
        return True
    if politica.permitir_subdominios:
        return any(host.endswith("." + permitido) for permitido in politica.hosts_permitidos)
    return False


def validar_destino(url: Any, politica: Politica, ips_resolvidos: Any = None) -> dict[str, Any]:
    """Valida um destino; devolve veredito sem ecoar a URL inteira."""
    motivos: list[str] = []
    if not isinstance(url, str) or not url or len(url) > 2048:
        return {"permitido": False, "motivos": ["url ausente ou acima de 2048 caracteres"]}
    if any(ord(c) < 32 or ord(c) == 127 for c in url) or " " in url:
        motivos.append("url com caractere de controle ou espaco")
    partes = urlsplit(url)
    esquema = partes.scheme.lower()
    if esquema not in politica.esquemas:
        motivos.append(f"esquema fora da lista permitida: {esquema or 'ausente'}")
    if partes.username or partes.password:
        motivos.append("url com credencial embutida recusada")
    host_bruto = partes.hostname or ""
    try:
        host = _normalizar_host(host_bruto) if host_bruto else ""
    except ValueError:
        host = ""
        motivos.append("host invalido")
    if not host:
        motivos.append("host ausente")
    elif _eh_ip(host):
        if not _ip_publico(host):
            motivos.append("destino IP nao publico recusado (SSRF)")
        if not _host_na_lista(host, politica):
            motivos.append("host fora da lista de destinos permitidos")
    else:
        if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
            motivos.append("host interno recusado (SSRF)")
        if not _host_na_lista(host, politica):
            motivos.append("host fora da lista de destinos permitidos")
    try:
        porta = partes.port
    except ValueError:
        porta = -1
        motivos.append("porta invalida")
    if porta is not None and porta not in politica.portas:
        motivos.append("porta fora da lista permitida")
    caminho = unquote(partes.path or "/")
    if ".." in caminho.split("/") or "\\" in caminho:
        motivos.append("caminho com travessia recusado")
    if ips_resolvidos is not None:
        if not isinstance(ips_resolvidos, (list, tuple)) or not ips_resolvidos:
            motivos.append("resolucao DNS ausente: falha fechada")
        elif not all(isinstance(ip, str) and _ip_publico(ip) for ip in ips_resolvidos):
            motivos.append("resolucao DNS aponta para endereco nao publico (rebinding)")
    return {
        "permitido": not motivos,
        "host": host or None,
        "esquema": esquema or None,
        "motivos": motivos,
    }


def validar_cadeia(urls: Any, politica: Politica) -> dict[str, Any]:
    """Valida a cadeia inteira: cada salto, sem downgrade e sem laco."""
    if not isinstance(urls, (list, tuple)) or not urls:
        return {"permitido": False, "motivos": ["cadeia de redirecionamento vazia"], "saltos": []}
    if len(urls) - 1 > politica.max_redirecionamentos:
        return {
            "permitido": False,
            "motivos": [f"redirecionamentos acima do teto de {politica.max_redirecionamentos}"],
            "saltos": [],
        }
    saltos = [validar_destino(url, politica) for url in urls]
    motivos: list[str] = []
    for indice, salto in enumerate(saltos):
        if not salto["permitido"]:
            motivos.append(f"salto {indice}: " + "; ".join(salto["motivos"]))
    esquemas = [urlsplit(str(u)).scheme.lower() for u in urls]
    if "https" in esquemas:
        primeiro_https = esquemas.index("https")
        if any(e != "https" for e in esquemas[primeiro_https:]):
            motivos.append("downgrade de https para esquema inseguro recusado")
    if len(set(map(str, urls))) != len(urls):
        motivos.append("laco de redirecionamento recusado")
    return {"permitido": not motivos, "motivos": motivos, "saltos": saltos}


def validar_origem_e_token(
    origem: Any,
    origens_permitidas: Any,
    token_apresentado: Any,
    token_esperado: Any,
) -> dict[str, Any]:
    motivos: list[str] = []
    permitidas = (
        {str(o) for o in origens_permitidas} if isinstance(origens_permitidas, (list, tuple, set, frozenset)) else set()
    )
    if not isinstance(origem, str) or origem not in permitidas:
        motivos.append("origem fora da lista fechada")
    if not isinstance(token_esperado, str) or not token_esperado:
        motivos.append("token esperado nao configurado: falha fechada")
    elif not isinstance(token_apresentado, str) or not hmac.compare_digest(
        token_apresentado.encode(), token_esperado.encode()
    ):
        motivos.append("token ausente ou divergente")
    return {"permitido": not motivos, "motivos": motivos}


def auditar_ferramenta(descricao: Any) -> dict[str, Any]:
    """Reprova ferramenta de navegador capaz de escapar do sandbox."""
    if not isinstance(descricao, dict):
        return {"aprovada": False, "achados": ["descricao da ferramenta ausente"], "capacidades": []}
    brutas = descricao.get("capacidades")
    if not isinstance(brutas, (list, tuple)) or not brutas:
        return {
            "aprovada": False,
            "achados": ["capacidades nao declaradas: ferramenta opaca reprova"],
            "capacidades": [],
        }
    capacidades = [str(c).strip().lower() for c in brutas]
    achados: list[str] = []
    for capacidade in capacidades:
        if capacidade in CAPACIDADES_PERIGOSAS:
            achados.append(f"{capacidade}: {CAPACIDADES_PERIGOSAS[capacidade]}")
        elif capacidade not in CAPACIDADES_SEGURAS:
            achados.append(f"{capacidade}: capacidade desconhecida reprova por falha fechada")
    if descricao.get("filtro_destino") is not True:
        achados.append("sem filtro de destino declarado (lista de permitidos)")
    if descricao.get("valida_redirecionamento") is not True:
        achados.append("sem validacao apos redirecionamento declarada")
    if descricao.get("sandbox") is not True:
        achados.append("sem sandbox declarado para a sessao compartilhada")
    if descricao.get("sessao_compartilhada") is True and descricao.get("isolamento_por_usuario") is not True:
        achados.append("sessao compartilhada sem isolamento por usuario")
    return {"aprovada": not achados, "achados": achados, "capacidades": capacidades}
