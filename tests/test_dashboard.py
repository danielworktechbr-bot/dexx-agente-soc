"""Dashboard SOC: governança, cards de todos os comandos, escape,
snapshot e servidor só localhost com refresh ao vivo."""
import json
import stat
import threading
import urllib.error
import urllib.request

import pytest

from dexx_agente_soc.autonomo import RegistroRodadas
from dexx_agente_soc.cli import main
from dexx_agente_soc.dashboard import (
    COMANDOS, DashboardBlocked, coletar_dados_dashboard,
    criar_servidor_dashboard, gerar_dashboard_html, salvar_dashboard)
from dexx_agente_soc.orchestrator import Orchestrator

TODOS = {
    "demo", "analisar", "cve", "hunt", "offsec", "web", "iniciar",
    "voz", "autonomo", "logs", "globalsoc-ao-vivo", "nmap-arquivo",
    "verificar-assinatura", "painel", "coletar-logs", "rastreio",
    "siem-edr", "catalogo", "dashboard",
}
AUTH = dict(autorizacao_ref="LAB-PROPRIO", aprovador="Daniel Medeiros")


def _access(tmp_path, extra=""):
    p = tmp_path / "access.log"
    p.write_text(
        '198.51.100.10 - - [19/Dec/2026:02:10:01 -0300] '
        '"GET / HTTP/1.1" 200 1234 "-" "Mozilla/5.0"\n'
        '203.0.113.7 - - [19/Dec/2026:02:11:01 -0300] '
        '"GET /.env?token=segredo123 HTTP/1.1" 404 153 "-" "curl"\n'
        + extra, encoding="utf-8")
    return p


def _siem(tmp_path):
    p = tmp_path / "alertas.jsonl"
    p.write_text(json.dumps({
        "timestamp": "2026-12-19T03:00:00-03:00", "severity": "critical",
        "title": "Credential dumping LSASS <script>alert(1)</script>",
        "host": "pc-01", "user": "maria", "source": "edr"}) + "\n",
        encoding="utf-8")
    return p


def test_governanca_obrigatoria(tmp_path):
    agent = Orchestrator()
    with pytest.raises(DashboardBlocked):
        coletar_dados_dashboard(agent, logs=[str(_access(tmp_path))],
                                autorizacao_ref="", aprovador="Daniel")
    with pytest.raises(DashboardBlocked):
        coletar_dados_dashboard(agent, logs=[str(_access(tmp_path))],
                                autorizacao_ref="LAB", aprovador="  ")


def test_todos_comandos_com_card_governanca_limite():
    assert {c[0] for c in COMANDOS} == TODOS
    assert len(COMANDOS) == 19
    for nome, categoria, descricao, comando, governanca, limite \
            in COMANDOS:
        assert categoria and descricao and governanca and limite
        assert comando.startswith("python3 -m dexx_agente_soc ")
        assert f" {nome}" in comando or comando.endswith(f" {nome}")


def test_html_completo_escapado_sem_externo(tmp_path):
    agent = Orchestrator()
    dados = coletar_dados_dashboard(
        agent, logs=[str(_access(tmp_path))],
        siem_edr=[str(_siem(tmp_path))],
        diretorio=str(tmp_path / "sem-rodadas"), **AUTH)
    html = gerar_dashboard_html(dados)
    # Seções pedidas
    for trecho in ("Risco agora", "Acessos web", "Alertas de logs",
                   "SIEM/EDR", "Catálogo Kali", "Antes/depois",
                   "Comandos do agente", "@dexx.offsec"):
        assert trecho in html, trecho
    assert html.count('class="cmd"') == 19
    for nome in TODOS:
        assert f">{nome}</code>" in html, nome
    # Gauge + severidade + acesso linha a linha
    assert 'aria-label="risco máximo' in html
    assert dados["risco_max"] >= 85  # LSASS crítico
    assert "203.0.113.7" in html and "/.env" in html
    # Segredo mascarado e XSS escapado (log/export = dado)
    assert "segredo123" not in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    # Zero recurso externo/CDN
    for proibido in ("src=", "href=", "@import", "url(",
                     "<link", "<script"):
        assert proibido not in html, proibido
    # Antes/depois ausente declarado
    assert "Nenhuma rodada autônoma registrada" in html
    # Auditoria íntegra com registro do dashboard
    assert agent.audit.verify()
    assert any(r["action"] == "dashboard_gerado"
               for r in agent.audit.records)


def test_exemplo_sintetico_rotulado(tmp_path):
    dados = coletar_dados_dashboard(
        Orchestrator(), diretorio=str(tmp_path), **AUTH)
    assert dados["sintetico"] is True
    html = gerar_dashboard_html(dados)
    assert "EXEMPLO SINTÉTICO" in html
    assert dados["acessos"] and dados["total_alertas"] > 0


def test_antes_depois_quando_ha_rodada(tmp_path):
    registro = RegistroRodadas(tmp_path / "rodadas.json")
    registro.registrar({
        "cliente": "Lab Proprio", "ts": "2026-12-19T03:00:00-03:00",
        "dry_run": False,
        "itens": [{"chave": "192.168.1.5|nmap-servicos",
                   "titulo": "Varredura <b>lab</b>", "risco": 10}],
        "comparacao": {"resumo": "Sem mudança desde a rodada "
                                 "anterior.",
                       "alertas": [{"nivel": "ATENÇÃO",
                                    "mensagem": "Risco subiu."}],
                       "primeira_rodada": False}})
    dados = coletar_dados_dashboard(
        Orchestrator(), logs=[str(_access(tmp_path))],
        diretorio=str(tmp_path), cliente="Lab Proprio", **AUTH)
    html = gerar_dashboard_html(dados)
    assert "última rodada" in html
    assert "Sem mudança desde a rodada anterior." in html
    assert "192.168.1.5|nmap-servicos" in html
    assert "<b>lab</b>" not in html


def test_salvar_snapshot_0600_e_extensao(tmp_path):
    dados = coletar_dados_dashboard(
        Orchestrator(), logs=[str(_access(tmp_path))],
        diretorio=str(tmp_path), incluir_catalogo=False, **AUTH)
    destino = salvar_dashboard(dados, tmp_path / "dashboard.html")
    assert destino.exists()
    assert stat.S_IMODE(destino.stat().st_mode) == 0o600
    assert "Catálogo não incluído" in destino.read_text(
        encoding="utf-8")
    with pytest.raises(DashboardBlocked):
        salvar_dashboard(dados, tmp_path / "dashboard.txt")


def test_servidor_so_localhost():
    agent = Orchestrator()
    with pytest.raises(DashboardBlocked):
        criar_servidor_dashboard(agent, host="0.0.0.0", porta=8765,
                                 **AUTH)
    with pytest.raises(DashboardBlocked):
        criar_servidor_dashboard(agent, host="192.168.1.5",
                                 porta=8765, **AUTH)
    with pytest.raises(DashboardBlocked):  # governança na criação
        criar_servidor_dashboard(agent, host="127.0.0.1", porta=0,
                                 autorizacao_ref="", aprovador="")


def test_servidor_ao_vivo_rele_fontes(tmp_path):
    access = _access(tmp_path)
    servidor = criar_servidor_dashboard(
        Orchestrator(), host="127.0.0.1", porta=0, refresh_segundos=5,
        logs=[str(access)], diretorio=str(tmp_path),
        incluir_catalogo=False, **AUTH)
    porta = servidor.server_address[1]
    fio = threading.Thread(target=servidor.serve_forever, daemon=True)
    fio.start()
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{porta}/", timeout=5) as r:
            corpo = r.read().decode("utf-8")
            assert r.status == 200
            assert "no-store" in r.headers["Cache-Control"]
            assert "default-src 'none'" in \
                r.headers["Content-Security-Policy"]
        assert 'http-equiv="refresh" content="5"' in corpo
        assert "/nova-pagina" not in corpo
        # Linha nova no log aparece no próximo acesso (ao vivo)
        with access.open("a", encoding="utf-8") as f:
            f.write('198.51.100.99 - - [19/Dec/2026:02:12:01 -0300] '
                    '"GET /nova-pagina HTTP/1.1" 200 10 "-" "Mozilla"\n')
        with urllib.request.urlopen(
                f"http://127.0.0.1:{porta}/", timeout=5) as r:
            assert "/nova-pagina" in r.read().decode("utf-8")
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(
                f"http://127.0.0.1:{porta}/etc/passwd", timeout=5)
        assert e.value.code == 404
    finally:
        servidor.shutdown()
        servidor.server_close()


def test_cli_snapshot_e_bloqueio(tmp_path, capsys):
    saida = tmp_path / "dashboard.html"
    rc = main(["dashboard", "--logs", str(_access(tmp_path)),
               "--siem-edr", str(_siem(tmp_path)),
               "--saida", str(saida),
               "--diretorio", str(tmp_path),
               "--autorizacao-ref", "LAB-PROPRIO",
               "--aprovar", "Daniel Medeiros"])
    assert rc == 0
    assert "Dashboard SOC local gerado" in capsys.readouterr().out
    assert saida.exists()
    # Host externo recusado sem subir servidor
    rc = main(["dashboard", "--servir", "8765", "--host", "0.0.0.0",
               "--autorizacao-ref", "LAB-PROPRIO",
               "--aprovar", "Daniel Medeiros"])
    assert rc == 2
    assert "BLOQUEADO" in capsys.readouterr().err
