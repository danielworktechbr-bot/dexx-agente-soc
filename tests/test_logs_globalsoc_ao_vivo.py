"""Logs locais + GlobalSOC ao vivo: detecção explicável, offline honesto,
governança/auditoria e integração na rodada autônoma (antes/depois)."""
import gzip, io, json
import pytest
from dexx_agente_soc.orchestrator import Orchestrator
from dexx_agente_soc.logs import (LogsBlocked, analisar_eventos,
                                  findings_logs, _normalizar)
from dexx_agente_soc.globalsoc import (GlobalSocBlocked,
                                       findings_globalsoc_ao_vivo)
from dexx_agente_soc.autonomo import (PlanoAutonomo, RegistroRodadas,
                                      executar_rodada, gerar_cron,
                                      relatorio_rodada, resumo_rodada)
from dexx_agente_soc.cli import main

AUTH = "\n".join(
    [f"Dec 19 02:0{i}:00 lab sshd[1]: Failed password for daniel "
     f"from 203.0.113.7 port 5100{i} ssh2" for i in range(6)]
    + ["Dec 19 02:07:00 lab sshd[1]: Accepted password for daniel "
       "from 203.0.113.7 port 51009 ssh2",
       "Dec 19 02:08:00 lab useradd[2]: new user: name=suporte2, "
       "UID=1005, GID=1005, home=/home/suporte2, shell=/bin/bash",
       "Dec 19 02:09:00 lab sudo: daniel : TTY=pts/0 ; USER=root ; "
       "COMMAND=/bin/bash",
       "Dec 19 02:10:00 lab app[3]: Server listening on 0.0.0.0 "
       "port 6379",
       "Dec 19 02:11:00 lab nginx[4]: SSL_accept error: certificate "
       "has expired"]) + "\n"

WINDOWS = """Event[0]:
  Log Name: Security
  Source: Microsoft-Windows-Security-Auditing
  Event ID: 4625
  Description:
    An account failed to log on.
    Account Name: Administrador
    Logon Type: 10
    Source Network Address: 198.51.100.9
Event[1]:
  Log Name: Security
  Event ID: 4720
  Description:
    A user account was created.
    Account Name: admin
    Target Account Name: suporte2
Event[2]:
  Log Name: System
  Event ID: 7045
  Description:
    A service was installed.
    Service Name: AtualizadorX
"""


def _titulos(findings):
    return " | ".join(f.title for f in findings)


def test_forca_bruta_sucesso_apos_falhas_e_demais_alertas(tmp_path):
    log = tmp_path / "auth.log"; log.write_text(AUTH, encoding="utf-8")
    agent = Orchestrator()
    findings = findings_logs(agent, [str(log)],
                             autorizacao_ref="LAB-PROPRIO",
                             aprovador="Daniel Medeiros")
    titulos = _titulos(findings)
    assert "Força bruta SSH de 203.0.113.7" in titulos
    assert "SUCESSO após falhas" in titulos
    assert "Usuário novo criado: suporte2" in titulos
    assert "Sudo por daniel" in titulos
    assert "porta 6379" in titulos          # Redis sensível
    assert "Erros TLS" in titulos
    sucesso = next(f for f in findings if "SUCESSO" in f.title)
    assert sucesso.risk >= 85 and sucesso.evidence["severidade"]
    assert sucesso.next_steps and sucesso.evidence["exemplos"]
    # auditoria registra fonte+sha256, nunca o conteúdo inteiro
    rec = agent.audit.records[-1]
    assert rec["action"] == "logs_varredura"
    assert rec["detail"]["fontes"][0]["sha256"]
    assert agent.audit.verify()


def test_poucas_falhas_nao_viram_forca_bruta():
    eventos = _normalizar(
        ["Dec 19 02:00:00 lab sshd[1]: Failed password for daniel "
         "from 192.168.1.9 port 1 ssh2"] * 2, "auth.log")
    assert analisar_eventos(eventos) == []


def test_windows_rdp_usuario_novo_e_servico(tmp_path):
    log = tmp_path / "security.txt"
    # 6 falhas RDP (4625 tipo 10) + usuário novo + serviço novo
    log.write_text(WINDOWS + WINDOWS.split("Event[1]")[0] * 5,
                   encoding="utf-8")
    findings = findings_logs(Orchestrator(), [str(log)])
    titulos = _titulos(findings)
    assert "Força bruta RDP de 198.51.100.9" in titulos
    assert "Usuário novo criado no Windows: suporte2" in titulos
    assert "Serviço novo instalado no Windows: AtualizadorX" in titulos


def test_journal_export_e_gz_e_pasta(tmp_path):
    journal = ("__REALTIME_TIMESTAMP=1766100000000000\n"
               "MESSAGE=Failed password for root from 203.0.113.8 "
               "port 22 ssh2\n\n") * 6
    (tmp_path / "journal.txt").write_text(journal, encoding="utf-8")
    with gzip.open(tmp_path / "auth.log.1.gz", "wt") as f:
        f.write("Dec 19 03:00:00 lab sudo: maria : user NOT in "
                "sudoers ; COMMAND=/bin/cat /etc/shadow\n")
    (tmp_path / "foto.png").write_bytes(b"\x89PNG")
    findings = findings_logs(Orchestrator(), [str(tmp_path)])
    titulos = _titulos(findings)
    assert "Força bruta SSH de 203.0.113.8" in titulos
    assert "Sudo negado para maria" in titulos
    assert "ignorado" in " ".join(findings[0].reasons)  # foto.png fora


def test_log_ausente_bloqueia_e_segredo_mascarado(tmp_path):
    with pytest.raises(LogsBlocked):
        findings_logs(Orchestrator(), [str(tmp_path / "nada.log")])
    log = tmp_path / "app.log"
    log.write_text("2026-12-19T02:00:00 app tls handshake failed "
                   "password=segredo123\n", encoding="utf-8")
    findings = findings_logs(Orchestrator(), [str(log)])
    texto = json.dumps([f.evidence for f in findings])
    assert "segredo123" not in texto and "[mascarado]" in texto


class _Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): self.close()


def _opener_falso(payloads, vistos=None):
    def abrir(req, timeout=None):
        if vistos is not None:
            vistos.append((req.full_url, req.headers.get("Authorization")))
        for caminho, payload in payloads.items():
            if req.full_url.endswith(caminho):
                return _Resp(json.dumps(payload).encode())
        raise AssertionError(req.full_url)
    return abrir


def test_globalsoc_ao_vivo_prioriza_sem_inventar():
    payloads = {
        "/api/health": {"status": "ok", "service": "GlobalSOC",
                        "version": "0.4.0"},
        "/api/overview": {"sources_registered": 42,
                          "sources_operational": 12, "publications": 100,
                          "vulnerabilities": 3, "kev": 1,
                          "coverage_note": "Cobertura real = fontes "
                                           "operacionais."},
        "/api/vulnerabilities": [
            {"cve": "CVE-2026-1111", "vendor": "X", "product": "Y",
             "cvss": 9.8, "epss": 0.9, "kev": 1,
             "assessment": {"score": 92.0, "band": "P0",
                            "uncertainty": "baixa", "missing": [],
                            "evidence": ["CISA KEV (+40)"]}},
            {"cve": "CVE-2026-2222", "cvss": None, "epss": None,
             "kev": 0}]}
    vistos = []
    agent = Orchestrator()
    findings = findings_globalsoc_ao_vivo(
        agent, base_url="http://127.0.0.1:8000", token="tok-teste",
        opener=_opener_falso(payloads, vistos))
    titulos = _titulos(findings)
    assert "12/42 fontes operacionais" in titulos
    assert "CVE-2026-1111" in titulos
    assert next(f for f in findings
                if "1111" in f.title).risk == 92
    sem_score = next(f for f in findings if "2222" in f.title)
    assert sem_score.risk == 0 and "nenhum valor inventado" in \
        " ".join(sem_score.reasons)
    assert all(auth == "Bearer tok-teste" for _, auth in vistos)
    # token nunca entra na auditoria
    assert "tok-teste" not in json.dumps(agent.audit.records)
    assert agent.audit.verify()


def test_globalsoc_offline_declara_indisponivel():
    def offline(req, timeout=None):
        raise ConnectionRefusedError("connection refused")
    agent = Orchestrator()
    findings = findings_globalsoc_ao_vivo(
        agent, base_url="http://127.0.0.1:8000", opener=offline)
    assert len(findings) == 1 and findings[0].risk == 0
    assert "INDISPONÍVEL" in findings[0].title
    assert "Nenhum dado foi inventado" in " ".join(findings[0].reasons)
    assert agent.audit.records[-1]["action"] == \
        "globalsoc_ao_vivo_indisponivel"


def test_globalsoc_url_com_credencial_recusada():
    with pytest.raises(GlobalSocBlocked):
        findings_globalsoc_ao_vivo(
            Orchestrator(), base_url="http://user:senha@127.0.0.1:8000")


def test_autonomo_com_logs_e_globalsoc_no_antes_depois(tmp_path):
    log = tmp_path / "auth.log"; log.write_text(AUTH, encoding="utf-8")
    plano = PlanoAutonomo(
        cliente="Lab Proprio", alvos=["192.168.1.5"],
        perfis=["nmap-servicos"], autorizacao_ref="LAB-PROPRIO",
        autorizante="Daniel Medeiros", escopo=["192.168.1.5"],
        aprovador="Daniel Medeiros", logs=[str(log)],
        globalsoc_ao_vivo=True)
    assert "--logs" in gerar_cron(plano)
    assert "--globalsoc-ao-vivo" in gerar_cron(plano)
    agent, reg = Orchestrator(), RegistroRodadas(tmp_path / "r.json")
    extras = findings_logs(agent, plano.logs,
                           autorizacao_ref="LAB-PROPRIO",
                           aprovador="Daniel Medeiros")
    extras += findings_globalsoc_ao_vivo(
        agent, opener=lambda req, timeout=None: (_ for _ in ()).throw(
            ConnectionRefusedError("off")))
    resultado = executar_rodada(agent, plano, reg, extras=extras)
    chaves = [i["chave"] for i in resultado["rodada"]["itens"]]
    assert any(c.endswith("|logs") for c in chaves)
    assert any(c.endswith("|globalsoc-ao-vivo") for c in chaves)
    relatorio = relatorio_rodada(agent, resultado)
    assert "Força bruta SSH" in relatorio
    assert "INDISPONÍVEL" in relatorio
    assert "risco alto" in resumo_rodada(resultado)


def test_cli_logs_e_globalsoc_offline(tmp_path, capsys):
    log = tmp_path / "auth.log"; log.write_text(AUTH, encoding="utf-8")
    assert main(["logs", str(log), "--autorizacao-ref", "LAB-PROPRIO",
                 "--aprovar", "Daniel Medeiros"]) == 0
    assert "Força bruta SSH" in capsys.readouterr().out
    # porta fechada local: declara indisponível, não inventa, sai 0
    assert main(["globalsoc-ao-vivo", "--url", "http://127.0.0.1:9",
                 "--timeout", "1"]) == 0
    assert "INDISPONÍVEL" in capsys.readouterr().out
