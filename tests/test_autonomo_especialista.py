"""v0.5.0 especialista: autonomia governada, memória por cliente,
GlobalSOC local, microfone opcional e relatório assinado."""
import json, stat
import pytest
from dexx_agente_soc.orchestrator import Orchestrator
from dexx_agente_soc.autonomo import (AutonomoBlocked, PlanoAutonomo,
    RegistroRodadas, comparar_rodadas, executar_rodada, gerar_cron,
    gerar_schtasks, gerar_systemd, relatorio_rodada, resumo_rodada)
from dexx_agente_soc.memoria import MemoriaCliente
from dexx_agente_soc.globalsoc import (GlobalSocBlocked, findings_globalsoc,
                                       ler_fonte)
from dexx_agente_soc.assinatura import (assinar_relatorio,
    carregar_ou_criar_chave, verificar_relatorio)
from dexx_agente_soc.voz import VozBlocked, gravar_microfone, transcrever_audio
from dexx_agente_soc.cli import main


def plano(**kw):
    base = dict(cliente="Lab Proprio", alvos=["192.168.1.5"],
                perfis=["nmap-servicos", "tls", "http", "dns"],
                autorizacao_ref="LAB-PROPRIO", autorizante="Daniel Medeiros",
                escopo=["192.168.1.5"], aprovador="Daniel Medeiros")
    base.update(kw)
    return PlanoAutonomo(**base)


def test_cron_diario_e_semanal():
    assert gerar_cron(plano()).startswith("0 3 * * *")
    semanal = gerar_cron(plano(frequencia="semanal", dia_semana="seg",
                               hora="04:30"))
    assert semanal.startswith("30 4 * * 1")
    assert "autonomo --agora" in semanal


def test_systemd_e_schtasks():
    units = gerar_systemd(plano(frequencia="semanal", dia_semana="sex"))
    assert "OnCalendar=Fri *-*-* 03:00:00" in units["dexx-agente-soc.timer"]
    assert "ExecStart=" in units["dexx-agente-soc.service"]
    assert "schtasks /Create" in gerar_schtasks(plano())
    assert "/SC WEEKLY" in gerar_schtasks(plano(frequencia="semanal"))


def test_plano_invalido_bloqueia():
    with pytest.raises(AutonomoBlocked):
        gerar_cron(plano(alvos=["10.0.0.9"]))          # fora do escopo
    with pytest.raises(AutonomoBlocked):
        gerar_cron(plano(perfis=["hydra"]))            # fora da allowlist
    with pytest.raises(AutonomoBlocked):
        gerar_cron(plano(hora="25:99"))
    with pytest.raises(AutonomoBlocked):
        executar_rodada(Orchestrator(), plano(aprovador=""),
                        RegistroRodadas("/tmp/nunca.json"))


def test_rodada_dry_run_salva_e_compara(tmp_path):
    agent, reg = Orchestrator(), RegistroRodadas(tmp_path / "rodadas.json")
    r1 = executar_rodada(agent, plano(), reg)
    assert r1["rodada"]["dry_run"] is True
    assert len(r1["findings"]) == 4
    assert r1["comparacao"]["primeira_rodada"] is True
    assert reg.ultima("Lab Proprio")["cliente"] == "Lab Proprio"
    r2 = executar_rodada(agent, plano(), reg)
    assert r2["comparacao"]["resumo"] == "Sem mudança desde a rodada anterior."
    assert "Rodada autônoma" in resumo_rodada(r2)
    rel = relatorio_rodada(agent, r2)
    assert "Antes/depois" in rel and "Cadeia íntegra: sim" in rel
    assert stat.S_IMODE((tmp_path / "rodadas.json").stat().st_mode) == 0o600


def test_comparacao_antes_depois_mudanca():
    antes = {"itens": [{"chave": "a|nmap-servicos", "risco": 10,
                        "sinais": ["0 portas"]}]}
    agora = {"itens": [{"chave": "a|nmap-servicos", "risco": 50,
                        "sinais": ["22/tcp open ssh"]},
                       {"chave": "a|tls", "risco": 40, "sinais": ["vencido"]}]}
    comp = comparar_rodadas(antes, agora)
    assert comp["novos"] == ["a|tls"]
    assert comp["mudancas"][0]["risco_antes"] == 10
    assert comp["mudancas"][0]["sinais_novos"] == ["22/tcp open ssh"]


def test_freio_humano_alvo_novo(tmp_path):
    agent, reg = Orchestrator(), RegistroRodadas(tmp_path / "r.json")
    executar_rodada(agent, plano(), reg)
    novo = plano(alvos=["192.168.1.5", "192.168.1.9"],
                 escopo=["192.168.1.5", "192.168.1.9"])
    with pytest.raises(AutonomoBlocked):
        executar_rodada(agent, novo, reg)
    r = executar_rodada(agent, novo, reg, confirmar_novos=True)
    assert len(r["findings"]) == 8


def test_memoria_cliente(tmp_path):
    agent, reg = Orchestrator(), RegistroRodadas(tmp_path / "r.json")
    mem = MemoriaCliente(tmp_path, "Lab Proprio")
    r = executar_rodada(agent, plano(), reg, memoria=mem.carregar())
    dados = mem.registrar_plano_e_rodada(plano(), r["rodada"])
    assert dados["alvos_aprovados"] == ["192.168.1.5"]
    assert "tls" in dados["perfis_aprovados"]
    assert len(dados["rodadas_resumo"]) == 1
    assert "Lab Proprio" in mem.resumo_texto()
    assert stat.S_IMODE(mem.caminho.stat().st_mode) == 0o600
    # memória alimenta o freio: perfil novo bloqueia sem confirmação
    with pytest.raises(AutonomoBlocked):
        executar_rodada(agent, plano(perfis=["nmap-portas"]), reg,
                        memoria=mem.carregar())


def test_globalsoc_json_sem_inventar(tmp_path):
    fonte = tmp_path / "globalsoc.json"
    fonte.write_text(json.dumps({"items": [
        {"cve": "CVE-2026-12345", "cvss": 9.8, "epss": 0.92, "kev": True,
         "fonte": "KEV"},
        {"cve": "CVE-2026-99999"},
        {"titulo": "Pico de alertas", "severidade": 70},
        {"titulo": "Sem severidade"}]}), encoding="utf-8")
    agent = Orchestrator()
    fs = findings_globalsoc(agent, fonte)
    assert fs[0].risk >= 90 and fs[0].evidence["sha256_fonte"]
    assert fs[1].risk == 0 and "nenhum valor inventado" in fs[1].reasons[0]
    assert fs[2].risk == 70
    assert fs[3].risk == 0 and "desconhecido" in fs[3].reasons[0]
    assert ler_fonte(fonte)["total"] == 4
    with pytest.raises(GlobalSocBlocked):
        findings_globalsoc(agent, tmp_path / "nao-existe.json")


def test_globalsoc_csv(tmp_path):
    fonte = tmp_path / "export.csv"
    fonte.write_text("cve,cvss,epss,kev,fonte\n"
                     "CVE-2026-12345,7.5,0.5,sim,GlobalSOC\n",
                     encoding="utf-8")
    fs = findings_globalsoc(Orchestrator(), fonte)
    assert fs[0].risk > 0 and "CVE-2026-12345" in fs[0].title


def test_relatorio_assinado_e_adulteracao(tmp_path):
    chave = carregar_ou_criar_chave(tmp_path / "chave.key")
    assert stat.S_IMODE((tmp_path / "chave.key").stat().st_mode) == 0o600
    assinado = assinar_relatorio("# Relatório\nrisco 10\n", chave)
    assert verificar_relatorio(assinado, chave)["valido"] is True
    adulterado = assinado.replace("risco 10", "risco 0")
    assert verificar_relatorio(adulterado, chave)["valido"] is False
    assert verificar_relatorio("# sem assinatura", chave)["valido"] is False


def test_microfone_grava_com_modulo_local_e_bloqueia_duracao(tmp_path):
    class Audio:
        def tobytes(self):
            return b"\x00\x00" * 16000
    class FakeSD:
        @staticmethod
        def rec(frames, samplerate, channels, dtype):
            assert samplerate == 16000 and channels == 1
            return Audio()
        @staticmethod
        def wait():
            pass
    destino = tmp_path / "comando.wav"
    assert gravar_microfone(1, str(destino),
                            sounddevice_module=FakeSD) == str(destino)
    assert destino.stat().st_size > 44
    with pytest.raises(VozBlocked):
        gravar_microfone(0, str(destino), sounddevice_module=FakeSD)
    with pytest.raises(VozBlocked):
        transcrever_audio("/tmp/x.wav", vosk_module=None,
                          which=lambda nome: None)


def test_transcrever_whisper_local_injetado():
    class Proc:
        returncode = 0
        stdout = "iniciar varredura no 192.168.1.5\n"
    texto = transcrever_audio(
        "/tmp/comando.wav", vosk_module=None,
        which=lambda nome: "/usr/bin/whisper" if nome == "whisper" else None,
        runner=lambda argv: Proc())
    assert texto == "iniciar varredura no 192.168.1.5"


def test_cli_autonomo_agendar_e_agora(tmp_path, capsys=None):
    base = ["autonomo", "--cliente", "Lab Proprio",
            "--alvos", "192.168.1.5", "--escopo", "192.168.1.5",
            "--autorizacao-ref", "LAB-PROPRIO",
            "--autorizante", "Daniel Medeiros",
            "--aprovar", "Daniel Medeiros",
            "--diretorio", str(tmp_path)]
    assert main(base + ["--agendar"]) == 0
    rel = tmp_path / "relatorio.md"
    assert main(base + ["--agora", "--sem-voz", "--assinar",
                        "--relatorio", str(rel)]) == 0
    assert "ASSINATURA DEXX" in rel.read_text(encoding="utf-8")
    assert main(["verificar-assinatura", str(rel),
                 "--diretorio", str(tmp_path)]) == 0
    assert main(base + ["--historico"]) == 0
