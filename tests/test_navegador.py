"""Verificador de navegador: destino, cadeia, origem, token e capacidades."""

import json

import pytest

from navegador_que_escapa_mcp import rate_limit, tools
from navegador_que_escapa_mcp.navegador import (
    Politica,
    auditar_ferramenta,
    validar_cadeia,
    validar_destino,
    validar_origem_e_token,
)

POLITICA = Politica.de_lista(["exemplo.com.br", "docs.exemplo.com.br"])


def test_destino_permitido_e_fora_da_lista():
    assert validar_destino("https://exemplo.com.br/pagina", POLITICA)["permitido"]
    fora = validar_destino("https://outro.example/pagina", POLITICA)
    assert not fora["permitido"] and any("fora da lista" in m for m in fora["motivos"])


@pytest.mark.parametrize(
    "url",
    [
        "http://exemplo.com.br/pagina",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://usuario:senha@exemplo.com.br/",
        "https://exemplo.com.br:22/",
        "https://exemplo.com.br/../segredo",
        "https://localhost/admin",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/admin",
        "https://exemplo.com.br com espaco",
        "",
        None,
        123,
    ],
)
def test_destino_perigoso_recusado(url):
    assert not validar_destino(url, POLITICA)["permitido"]


def test_subdominio_so_se_declarado():
    assert not validar_destino("https://app.exemplo.com.br/", POLITICA)["permitido"]
    com_sub = Politica.de_lista(["exemplo.com.br"], permitir_subdominios=True)
    assert validar_destino("https://app.exemplo.com.br/", com_sub)["permitido"]
    assert not validar_destino("https://exemplo.com.br.evil.example/", com_sub)["permitido"]


def test_dns_rebinding_recusado():
    ok = validar_destino("https://exemplo.com.br/", POLITICA, ips_resolvidos=["93.184.216.34"])
    assert ok["permitido"]
    mau = validar_destino("https://exemplo.com.br/", POLITICA, ips_resolvidos=["192.168.0.10"])
    assert not mau["permitido"]
    assert not validar_destino("https://exemplo.com.br/", POLITICA, ips_resolvidos=[])["permitido"]


def test_cadeia_redirecionamento():
    boa = validar_cadeia(["https://exemplo.com.br/a", "https://docs.exemplo.com.br/b"], POLITICA)
    assert boa["permitido"]
    fuga = validar_cadeia(["https://exemplo.com.br/a", "https://evil.example/b"], POLITICA)
    assert not fuga["permitido"]
    downgrade = validar_cadeia(["https://exemplo.com.br/a", "http://exemplo.com.br/b"], POLITICA)
    assert not downgrade["permitido"]
    laco = validar_cadeia(["https://exemplo.com.br/a", "https://exemplo.com.br/a"], POLITICA)
    assert not laco["permitido"]
    longa = validar_cadeia([f"https://exemplo.com.br/{i}" for i in range(8)], POLITICA)
    assert not longa["permitido"]
    assert not validar_cadeia([], POLITICA)["permitido"]


def test_origem_e_token():
    ok = validar_origem_e_token(
        "https://painel.exemplo.com.br", ["https://painel.exemplo.com.br"], "segredo", "segredo"
    )
    assert ok["permitido"]
    permitidas = ["https://painel.exemplo.com.br"]
    assert not validar_origem_e_token("https://evil.example", permitidas, "segredo", "segredo")["permitido"]
    assert not validar_origem_e_token(permitidas[0], permitidas, "errado", "segredo")["permitido"]
    assert not validar_origem_e_token(permitidas[0], permitidas, "segredo", "")["permitido"]


def test_auditoria_capacidades():
    segura = {
        "capacidades": ["navegar", "ler_texto", "captura_tela"],
        "filtro_destino": True,
        "valida_redirecionamento": True,
        "sandbox": True,
    }
    assert auditar_ferramenta(segura)["aprovada"]
    for perigosa in ("executar_javascript", "cookies", "storage", "download", "devtools"):
        descricao = {**segura, "capacidades": ["navegar", perigosa]}
        assert not auditar_ferramenta(descricao)["aprovada"], perigosa
    assert not auditar_ferramenta({**segura, "filtro_destino": False})["aprovada"]
    assert not auditar_ferramenta({**segura, "sandbox": False})["aprovada"]
    assert not auditar_ferramenta({"capacidades": []})["aprovada"]
    assert not auditar_ferramenta(None)["aprovada"]
    compartilhada = {**segura, "sessao_compartilhada": True}
    assert not auditar_ferramenta(compartilhada)["aprovada"]
    assert auditar_ferramenta({**compartilhada, "isolamento_por_usuario": True})["aprovada"]


def test_ferramentas_mcp_navegador():
    rate_limit.limpar()
    destino = json.loads(tools.validar_destino_navegador("https://exemplo.com.br/", ["exemplo.com.br"]))
    assert destino["veredito"]["permitido"]
    cadeia = json.loads(
        tools.validar_redirecionamentos(["https://exemplo.com.br/", "https://evil.example/"], ["exemplo.com.br"])
    )
    assert not cadeia["veredito"]["permitido"]
    auditoria = json.loads(
        tools.auditar_ferramenta_navegador(
            {
                "capacidades": ["executar_javascript"],
                "filtro_destino": True,
                "valida_redirecionamento": True,
                "sandbox": True,
            }
        )
    )
    assert not auditoria["veredito"]["aprovada"]
    assert not json.loads(tools.validar_destino_navegador("https://exemplo.com.br/", []))["ok"]


def test_ferramentas_do_servidor_navegador():
    from navegador_que_escapa_mcp import server

    rate_limit.limpar()
    destino = json.loads(server.validar_destino_navegador("https://exemplo.com.br/", ["exemplo.com.br"]))
    assert destino["veredito"]["permitido"]
    cadeia = json.loads(server.validar_redirecionamentos(["https://exemplo.com.br/"], ["exemplo.com.br"]))
    assert cadeia["veredito"]["permitido"]
    auditoria = json.loads(
        server.auditar_ferramenta_navegador(
            {"capacidades": ["navegar"], "filtro_destino": True, "valida_redirecionamento": True, "sandbox": True}
        )
    )
    assert auditoria["veredito"]["aprovada"]


def test_politica_e_ramos_extremos():
    with pytest.raises(ValueError):
        Politica.de_lista("exemplo.com.br")
    with pytest.raises(ValueError):
        Politica.de_lista([])
    with pytest.raises(ValueError):
        Politica.de_lista(["host invalido!"])
    politica = Politica.de_lista(["*.exemplo.com.br"])
    assert validar_destino("https://exemplo.com.br:443/", politica)["permitido"]
    assert not validar_destino("https://exemplo.com.br:99999/", politica)["permitido"]
    assert not validar_destino("https:///sem-host", politica)["permitido"]
    assert not validar_destino("https://exemplo.com.br\\@evil.example/", politica)["permitido"]
    assert not validar_destino("x" * 3000, politica)["permitido"]
    assert not validar_destino("https://exemplo.com.br/", politica, ips_resolvidos="93.184.216.34")["permitido"]
    assert not validar_cadeia("https://exemplo.com.br/", politica)["permitido"]
    assert not auditar_ferramenta({"capacidades": ["teletransporte"]})["aprovada"]
    rate_limit.limpar()
    assert not json.loads(tools.validar_redirecionamentos([], []))["ok"]
