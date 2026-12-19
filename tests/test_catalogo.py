"""Catálogo governado: inventário seguro, sem executar ferramenta."""
import json
import subprocess
from types import SimpleNamespace

import pytest

from dexx_agente_soc.catalogo import (
    CATEGORIAS, LAB, NO_AGENTE, CatalogoBlocked, catalogo_texto,
    coletar_catalogo)
from dexx_agente_soc.cli import main

REQUERIDAS = {
    "nmap", "nikto", "nuclei", "gobuster", "whatweb", "sslscan",
    "testssl.sh", "enum4linux-ng", "smbclient", "ldapsearch", "dig",
    "whois", "traceroute", "autopsy", "sleuthkit/fls",
    "volatility3/vol", "bulk_extractor", "foremost", "exiftool",
    "hashdeep", "tshark", "tcpdump", "wireshark", "aircrack-ng",
    "kismet", "sherlock", "theHarvester", "subfinder", "amass",
    "httpx", "ffuf", "sqlmap", "hydra", "john", "hashcat",
    "metasploit",
}
LAB_ONLY = {"sqlmap", "hydra", "john", "hashcat", "metasploit"}


def _fake(instaladas):
    chamadas = []

    def which(nome):
        return f"/usr/bin/{nome}" if nome in instaladas else None

    def runner(argv, timeout):
        chamadas.append((list(argv), timeout))
        return SimpleNamespace(
            stdout=f"{argv[0]} version 1.2.3\n", stderr="",
            returncode=0)

    return which, runner, chamadas


def test_todas_categorias_e_ferramentas_presentes():
    dados = coletar_catalogo(which_fn=lambda n: None,
                             runner=lambda a, t: pytest.fail("rodou"))
    nomes = {x["nome"] for x in dados["ferramentas"]}
    assert REQUERIDAS <= nomes
    for cat in CATEGORIAS:
        assert any(x["categoria"] == cat
                   for x in dados["ferramentas"]), cat
    assert dados["categorias"] == CATEGORIAS


def test_lab_only_marcado_nao_vendavel():
    dados = coletar_catalogo(which_fn=lambda n: None,
                             runner=lambda a, t: pytest.fail("rodou"))
    for x in dados["ferramentas"]:
        if x["nome"] in LAB_ONLY:
            assert x["lab_only"] is True and x["status"] == LAB
    nmap = next(x for x in dados["ferramentas"] if x["nome"] == "nmap")
    assert nmap["status"] == NO_AGENTE and not nmap["lab_only"]


def test_deteccao_e_versao_argv_fixo_seguro():
    which, runner, chamadas = _fake({"nmap", "nikto", "dig"})
    dados = coletar_catalogo(which_fn=which, runner=runner, timeout=3)
    por_nome = {x["nome"]: x for x in dados["ferramentas"]}
    assert por_nome["nmap"]["instalado"] is True
    assert por_nome["nmap"]["caminho"] == "/usr/bin/nmap"
    assert "1.2.3" in por_nome["nmap"]["versao"]
    assert por_nome["sqlmap"]["instalado"] is False
    assert por_nome["sqlmap"]["versao"] is None
    # só argv fixo de versão, timeout respeitado, nada de alvo/shell
    assert chamadas and all(t == 3 for _, t in chamadas)
    for argv, _ in chamadas:
        assert len(argv) == 2
        assert argv[1] in {"--version", "-version", "-Version", "-V",
                           "-v", "-ver", "-VV", "-h", "--help",
                           "version"}
    assert {a[0] for a, _ in chamadas} == {
        "/usr/bin/nmap", "/usr/bin/nikto", "/usr/bin/dig"}


def test_gui_e_framework_nao_sao_lancados():
    which, runner, chamadas = _fake({"autopsy", "msfconsole"})
    dados = coletar_catalogo(which_fn=which, runner=runner)
    assert chamadas == []
    for nome in ("autopsy", "metasploit"):
        x = next(y for y in dados["ferramentas"] if y["nome"] == nome)
        assert x["instalado"] is True and x["versao"] is None
        assert "não consultada" in x["versao_erro"]


def test_timeout_e_erro_de_versao_declarados():
    def runner_timeout(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    dados = coletar_catalogo(categoria="web",
                             which_fn=lambda n: f"/usr/bin/{n}",
                             runner=runner_timeout)
    nikto = next(x for x in dados["ferramentas"]
                 if x["nome"] == "nikto")
    assert nikto["versao"] is None and "timeout" in nikto["versao_erro"]

    def runner_erro(argv, timeout):
        raise OSError("permissão negada")

    dados = coletar_catalogo(categoria="DNS",
                             which_fn=lambda n: f"/usr/bin/{n}",
                             runner=runner_erro)
    assert all(x["versao"] is None for x in dados["ferramentas"])


def test_filtro_categoria_alias_e_invalida():
    which, runner, _ = _fake(set())
    for pedido, esperado in [("forense", "forense"), ("SMB", "SMB/LDAP"),
                             ("edr", "SIEM/EDR"),
                             ("threat-intel", "threat intel"),
                             ("relatório", "relatorio"), ("tls", "TLS")]:
        dados = coletar_catalogo(categoria=pedido, which_fn=which,
                                 runner=runner)
        assert dados["categorias"] == [esperado]
        assert all(x["categoria"] == esperado
                   for x in dados["ferramentas"])
    with pytest.raises(CatalogoBlocked):
        coletar_catalogo(categoria="exploit", which_fn=which,
                         runner=runner)


def test_interno_instalado_e_json_serializavel():
    dados = coletar_catalogo(which_fn=lambda n: None,
                             runner=lambda a, t: pytest.fail("rodou"))
    internos = [x for x in dados["ferramentas"] if x["interno"]]
    assert internos and all(x["instalado"] for x in internos)
    assert json.loads(json.dumps(dados, ensure_ascii=False))["resumo"]
    texto = catalogo_texto(dados)
    assert "cadeia de custódia" in texto
    assert "LAB ONLY" in texto and "não vendável" in texto


def test_cli_catalogo_json_e_categoria_invalida(capsys):
    assert main(["catalogo", "--categoria", "relatorio",
                 "--json"]) == 0
    dados = json.loads(capsys.readouterr().out)
    assert dados["categorias"] == ["relatorio"]
    assert dados["ferramentas"][0]["instalado"] is True
    assert main(["catalogo", "--categoria", "inexistente"]) == 2
    assert "BLOQUEADO" in capsys.readouterr().err
