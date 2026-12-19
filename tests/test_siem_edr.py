import gzip
import json

import pytest

from dexx_agente_soc.autonomo import PlanoAutonomo
from dexx_agente_soc.cli import main
from dexx_agente_soc.orchestrator import Orchestrator
from dexx_agente_soc.siem_edr import (SiemEdrBlocked, analisar_eventos_siem_edr,
                                      findings_siem_edr)

AUTH = {"autorizacao_ref": "LAB-PROPRIO", "aprovador": "Daniel Medeiros"}


def _arquivo(tmp_path, nome, conteudo):
    p = tmp_path / nome
    p.write_text(conteudo, encoding="utf-8")
    return str(p)


def _categorias(findings):
    return {f.evidence.get("categoria") for f in findings[1:]}


def test_exemplo_sintetico_detecta_categorias_e_repeticao():
    agent = Orchestrator()
    findings = findings_siem_edr(
        agent, ["examples/siem-edr-exemplo.jsonl"], **AUTH)
    assert findings[0].evidence["eventos"] == 8
    assert findings[0].evidence["formatos"] == {"wazuh-json": 2, "json": 6}
    assert {"ransomware", "credencial-lsass", "powershell-codificado",
            "edr-adulterado", "persistencia", "lolbin", "novo-admin",
            "repeticao-host-usuario"} <= _categorias(findings)
    # scan limpo ("no threats found") não vira alerta de malware
    assert "malware" not in _categorias(findings)
    assert agent.audit.verify()


def test_wazuh_normaliza_host_usuario_severidade(tmp_path):
    linha = json.dumps({
        "timestamp": "2026-12-19T03:00:00-03:00",
        "rule": {"id": "5710", "level": 12,
                 "description": "Multiple authentication failures"},
        "agent": {"name": "srv-01"},
        "data": {"win": {"eventdata": {"targetUserName": "admin"}}},
        "decoder": {"name": "windows"}})
    agent = Orchestrator()
    findings = findings_siem_edr(
        agent, [_arquivo(tmp_path, "wazuh.jsonl", linha)], **AUTH)
    alerta = findings[1]
    assert alerta.evidence["categoria"] == "severidade-alta"
    assert alerta.evidence["host"] == "srv-01"
    assert alerta.evidence["usuario"] == "admin"
    assert alerta.risk == 80  # level 12/15 -> 80/100


def test_cef_syslog_e_defender_sysmon_texto(tmp_path):
    cef = ("CEF:0|Vendor|EDR|1.0|100|Malware detected|9|"
           "dhost=pc-01 duser=ana src=203.0.113.7 rt=2026-12-19T03:00:00")
    syslog = ("<131>Dec 19 03:01:00 srv-01 edr-agent: "
              "user=bruno rule=scheduled_task_created "
              "msg=\"scheduled task created by unknown\"")
    win = """Event[0]:
  Log Name: Microsoft-Windows-Sysmon/Operational
  Source: Microsoft-Windows-Sysmon
  Event ID: 1
  Computer: pc-02
  User: carla
  Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe
  CommandLine: powershell -EncodedCommand SQBFAFgA -Password segredo123
Event[1]:
  Log Name: Microsoft-Windows-Windows Defender/Operational
  Source: Microsoft-Windows-Windows Defender
  Event ID: 1116
  Computer: pc-03
  Threat Name: Trojan:Win32/Exemplo
  Severity: High
"""
    agent = Orchestrator()
    findings = findings_siem_edr(agent, [
        _arquivo(tmp_path, "alertas.cef", cef),
        _arquivo(tmp_path, "siem.log", syslog),
        _arquivo(tmp_path, "defender-sysmon.txt", win)], **AUTH)
    assert findings[0].evidence["eventos"] == 4
    formatos = findings[0].evidence["formatos"]
    assert formatos["cef"] == 1 and formatos["syslog"] == 1
    assert {"malware", "persistencia",
            "powershell-codificado"} <= _categorias(findings)
    texto = json.dumps([f.evidence for f in findings], ensure_ascii=False)
    assert "segredo123" not in texto
    assert "[mascarado]" in texto


def test_json_array_e_campos_ausentes_declarados(tmp_path):
    dados = [{"severity": "critical", "title": "Alerta sem host"},
             {"title": "só título"}]
    agent = Orchestrator()
    findings = findings_siem_edr(
        agent, [_arquivo(tmp_path, "export.json", json.dumps(dados))],
        **AUTH)
    resumo = findings[0]
    assert resumo.evidence["eventos"] == 2
    assert resumo.evidence["campos_ausentes"]["host"] == 2
    assert resumo.evidence["campos_ausentes"]["severidade_score"] == 1
    assert any("Campo ausente declarado" in r for r in resumo.reasons)
    assert "host não informado" in findings[1].title


def test_governanca_obrigatoria_e_arquivo_ausente(tmp_path):
    agent = Orchestrator()
    caminho = _arquivo(tmp_path, "a.jsonl", '{"title": "x"}')
    with pytest.raises(SiemEdrBlocked):
        findings_siem_edr(agent, [caminho], aprovador="Daniel")
    with pytest.raises(SiemEdrBlocked):
        findings_siem_edr(agent, [caminho], autorizacao_ref="LAB")
    with pytest.raises(SiemEdrBlocked):
        findings_siem_edr(agent, [str(tmp_path / "nada.jsonl")], **AUTH)


def test_segredo_mascarado_e_auditoria_sem_conteudo(tmp_path):
    linha = json.dumps({
        "severity": "high", "host": "pc-01", "user": "ana",
        "title": "Malware detected token=abc123secreto",
        "commandline": "curl https://x.exemplo/?token=xyz789"})
    agent = Orchestrator()
    findings = findings_siem_edr(
        agent, [_arquivo(tmp_path, "edr.jsonl", linha)], **AUTH)
    tudo = json.dumps([f.__dict__ for f in findings], ensure_ascii=False)
    auditoria = json.dumps(agent.audit.records, ensure_ascii=False)
    for segredo in ("abc123secreto", "xyz789"):
        assert segredo not in tudo and segredo not in auditoria
    registro = agent.audit.records[-1]
    assert registro["action"] == "siem_edr_varredura"
    assert len(registro["detail"]["fontes"][0]["sha256"]) == 64
    assert registro["detail"]["autorizacao_ref"] == "LAB-PROPRIO"
    assert agent.audit.verify()


def test_repeticao_respeita_limite():
    eventos = [{
        "ts": None, "host": "pc-01", "user": "ana",
        "severidade_score": 55, "severidade": "ATENÇÃO",
        "regra": f"alerta {i}", "fonte": "siem", "formato": "json",
        "arquivo": "x", "texto": f"alerta {i}", "campos": {}}
        for i in range(4)]
    assert analisar_eventos_siem_edr(eventos, limite_repetidos=5) == []
    eventos.append(dict(eventos[0], regra="alerta 4", texto="alerta 4"))
    achados = analisar_eventos_siem_edr(eventos, limite_repetidos=5)
    assert [a.evidence["categoria"] for a in achados] == \
        ["repeticao-host-usuario"]


def test_pasta_gz_e_json_invalido_contado(tmp_path):
    pasta = tmp_path / "exports"
    pasta.mkdir()
    with gzip.open(pasta / "wazuh.jsonl.gz", "wt", encoding="utf-8") as f:
        f.write(json.dumps({"severity": "high", "host": "pc-01",
                            "user": "ana", "title": "Trojan detected"}))
        f.write("\n{json quebrado\n")
    (pasta / "foto.png").write_bytes(b"\x89PNG")
    agent = Orchestrator()
    findings = findings_siem_edr(agent, [str(pasta)], **AUTH)
    assert findings[0].evidence["eventos"] == 1
    assert findings[0].evidence["fontes"][0]["linhas_ignoradas"] == 1
    assert "malware" in _categorias(findings)


def test_cli_siem_edr_e_bloqueio(capsys):
    rc = main(["siem-edr", "examples/siem-edr-exemplo.jsonl",
               "--autorizacao-ref", "LAB-PROPRIO",
               "--aprovar", "Daniel Medeiros"])
    saida = capsys.readouterr().out
    assert rc == 0
    assert "Ingestão SIEM/EDR" in saida
    assert "não substitui o SIEM/EDR" in saida
    rc = main(["siem-edr", "examples/nao-existe.jsonl",
               "--autorizacao-ref", "LAB-PROPRIO",
               "--aprovar", "Daniel Medeiros"])
    assert rc == 2
    assert "BLOQUEADO" in capsys.readouterr().err


def test_autonomo_siem_edr_no_plano_e_na_rodada(tmp_path, capsys):
    plano = PlanoAutonomo(
        cliente="Lab", alvos=["192.168.1.5"], perfis=["nmap-servicos"],
        autorizacao_ref="LAB-PROPRIO", autorizante="Daniel Medeiros",
        escopo=["192.168.1.5"], aprovador="Daniel Medeiros",
        siem_edr=["examples/siem-edr-exemplo.jsonl"])
    assert plano.validar() == []
    assert "--siem-edr" in plano.comando_rodada()
    rc = main(["autonomo", "--agora", "--cliente", "Lab",
               "--alvos", "192.168.1.5", "--perfis", "nmap-servicos",
               "--autorizacao-ref", "LAB-PROPRIO",
               "--autorizante", "Daniel Medeiros",
               "--escopo", "192.168.1.5",
               "--aprovar", "Daniel Medeiros",
               "--siem-edr", "examples/siem-edr-exemplo.jsonl",
               "--sem-voz", "--diretorio", str(tmp_path)])
    saida = capsys.readouterr().out
    assert rc == 0
    assert "Ingestão SIEM/EDR" in saida
    assert "Dump de credencial (LSASS)" in saida
