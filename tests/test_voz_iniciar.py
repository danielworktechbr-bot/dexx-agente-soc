import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import pytest
from dexx_agente_soc import Orchestrator
from dexx_agente_soc.offsec import OffSecBlocked, autorizacao_janela_automatica
from dexx_agente_soc.voz import (VozBlocked, executar_frase, falar, ouvir,
                                 parse_frase, resumo_falado)

def auth(escopo=("192.168.1.5",)):
    return autorizacao_janela_automatica("LAB-PROPRIO", "Daniel Medeiros",
                                         list(escopo))

def test_parse_frase_varredura_ip():
    p = parse_frase("iniciar varredura no 192.168.1.5")
    assert p["alvo"] == "192.168.1.5" and p["perfil"] == "nmap-servicos"

def test_parse_frase_portas_e_host():
    p = parse_frase("varrer portas do servidor.local")
    assert p["alvo"] == "servidor.local" and p["perfil"] == "nmap-portas"

def test_parse_frase_sem_alvo_ou_acao_bloqueia():
    with pytest.raises(VozBlocked):
        parse_frase("iniciar varredura")
    with pytest.raises(VozBlocked):
        parse_frase("apagar tudo no 192.168.1.5")
    with pytest.raises(VozBlocked):
        parse_frase("varredura no 999.1.1.1")

def test_voz_sem_confirmacao_bloqueia():
    a = Orchestrator()
    with pytest.raises(VozBlocked):
        executar_frase(a, "iniciar varredura no 192.168.1.5", auth(),
                       "Daniel Medeiros", confirmar=False)

def test_voz_sem_autorizacao_bloqueia():
    a = Orchestrator()
    with pytest.raises(VozBlocked):
        executar_frase(a, "iniciar varredura no 192.168.1.5", None,
                       "Daniel Medeiros", confirmar=True)

def test_voz_fora_do_escopo_bloqueia():
    a = Orchestrator()
    with pytest.raises(OffSecBlocked):
        executar_frase(a, "iniciar varredura no 10.0.0.9", auth(),
                       "Daniel Medeiros", confirmar=True)

def test_voz_confirmada_dry_run_e_resumo():
    a = Orchestrator(); falado = []
    r = executar_frase(a, "iniciar varredura no 192.168.1.5", auth(),
                       "Daniel Medeiros", confirmar=lambda plano: True,
                       falar_fn=lambda t: falado.append(t) or
                       {"falado": False, "metodo": "texto", "texto": t})
    assert r["finding"].evidence["dry_run"] is True
    assert "192.168.1.5" in r["resumo"] and falado == [r["resumo"]]
    assert a.audit.verify()

def test_falar_fallback_sem_motor():
    r = falar("teste", plataforma="linux", which=lambda _: None)
    assert r["falado"] is False and "texto" in r["metodo"]

def test_falar_espeak_ng_local():
    chamadas = []
    r = falar("olá", plataforma="linux",
              which=lambda m: "/usr/bin/" + m,
              runner=lambda argv, **kw: chamadas.append((argv, kw)))
    assert r["falado"] is True and r["metodo"] == "espeak-ng"
    assert chamadas[0][0][0] == "espeak-ng"

def test_falar_espeak_falha_nao_finge_sucesso():
    class R:
        returncode = 1
        stderr = b"ALSA: cannot open audio device"
    r = falar("teste", plataforma="linux",
              which=lambda m: "/usr/bin/" + m if m == "espeak-ng" else None,
              runner=lambda argv, **kw: R())
    assert r["falado"] is False and "falhou" in r["metodo"]
    assert "ALSA" in r["erro"] and "pactl" in r["dica"]

def test_falar_sapi_windows_sem_injecao():
    chamadas = []
    r = falar('"; rm -rf / #', plataforma="win32",
              which=lambda m: "powershell",
              runner=lambda argv, **kw: chamadas.append((argv, kw)))
    assert r["falado"] is True and r["metodo"] == "sapi-windows"
    argv, kw = chamadas[0]
    assert "rm -rf" not in " ".join(argv)          # texto vai por env, não no script
    assert kw["env"]["DEXX_VOZ_TEXTO"] == '"; rm -rf / #'

def test_ouvir_texto_simula_transcricao():
    assert ouvir("  iniciar varredura no 192.168.1.5 ") == \
        "iniciar varredura no 192.168.1.5"
    assert ouvir(None, input_fn=lambda _: "varredura no 192.168.1.5") == \
        "varredura no 192.168.1.5"

def test_iniciar_comando_unico_dry_run():
    a = Orchestrator()
    findings = a.iniciar("192.168.1.5", auth(), "Daniel Medeiros")
    assert [f.tool for f in findings] == ["verificador", "threat_intel", "offsec"]
    assert findings[-1].evidence["dry_run"] is True
    assert "Risco" in resumo_falado(findings)

def test_iniciar_sem_autorizacao_bloqueia():
    a = Orchestrator()
    with pytest.raises(OffSecBlocked):
        a.iniciar("192.168.1.5", None, "Daniel Medeiros")
    with pytest.raises(OffSecBlocked):
        a.iniciar("10.0.0.9", auth(), "Daniel Medeiros")  # fora do escopo

def test_janela_automatica_agora_menos5_mais2h():
    from datetime import datetime, timedelta, timezone
    agora = datetime(2026, 12, 18, 23, 0, tzinfo=timezone.utc)
    au = autorizacao_janela_automatica("LAB", "Daniel", ["192.168.1.5"], agora)
    assert au.janela_inicio == agora - timedelta(minutes=5)
    assert au.janela_fim == agora + timedelta(hours=2)
    assert au.validar("192.168.1.5", agora) == []
