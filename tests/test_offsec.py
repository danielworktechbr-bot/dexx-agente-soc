import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from datetime import datetime, timedelta, timezone
import pytest
from dexx_agente_soc import Orchestrator
from dexx_agente_soc.offsec import (Authorization, OffSecBlocked,
                                    ALLOWLIST, montar_comando)

AGORA = datetime.now(timezone.utc)

def auth(**kw):
    base = dict(referencia="OS-001", autorizante="Dono do sistema",
                escopo=["exemplo.local"],
                janela_inicio=AGORA - timedelta(hours=1),
                janela_fim=AGORA + timedelta(hours=1), escrita=True)
    base.update(kw)
    return Authorization(**base)

def test_sem_autorizacao_bloqueia():
    with pytest.raises(OffSecBlocked):
        Orchestrator().offsec_scan("nmap-servicos", "exemplo.local", None, "Daniel")

def test_autorizacao_nao_escrita_bloqueia():
    with pytest.raises(OffSecBlocked):
        Orchestrator().offsec_scan("nmap-servicos", "exemplo.local",
                                   auth(escrita=False), "Daniel")

def test_alvo_fora_do_escopo_bloqueia():
    with pytest.raises(OffSecBlocked):
        Orchestrator().offsec_scan("nmap-servicos", "outro.local", auth(), "Daniel")

def test_fora_da_janela_bloqueia():
    a = auth(janela_inicio=AGORA + timedelta(days=1),
             janela_fim=AGORA + timedelta(days=2))
    agente = Orchestrator()
    with pytest.raises(OffSecBlocked):
        agente.offsec.planejar("nmap-servicos", "exemplo.local", a, "Daniel",
                               agora=AGORA)

def test_sem_aprovacao_humana_bloqueia():
    with pytest.raises(OffSecBlocked):
        Orchestrator().offsec_scan("nmap-servicos", "exemplo.local", auth(), None)

def test_perfil_fora_da_allowlist_bloqueia():
    with pytest.raises(OffSecBlocked):
        montar_comando("metasploit", "exemplo.local")
    with pytest.raises(OffSecBlocked):
        Orchestrator().offsec_scan("sqlmap", "exemplo.local", auth(), "Daniel")

def test_allowlist_sem_exploracao():
    for perfil, spec in ALLOWLIST.items():
        cmd = " ".join(spec["argv"]).lower()
        for proibido in ("--script", "exploit", "brute", "fuzz", "hydra"):
            assert proibido not in cmd, perfil

def test_alvo_com_injecao_recusado():
    for alvo in ("exemplo.local; rm -rf /", "-oN /tmp/x", "a b", "$(id)"):
        with pytest.raises(OffSecBlocked):
            montar_comando("nmap-servicos", alvo)

def test_dry_run_padrao_nao_executa():
    agente = Orchestrator()
    f = agente.offsec_scan("nmap-servicos", "exemplo.local", auth(), "Daniel")
    assert f.evidence["dry_run"] is True
    assert any("nenhum pacote" in r for r in f.reasons)
    assert f.evidence["comando"][0] == "nmap"
    assert agente.audit.verify()

def test_execucao_exige_flag_e_registra_auditoria():
    chamadas = []
    class Proc:
        returncode = 0
        stdout = "80/tcp open http nginx\n443/tcp open https nginx\n"
    def runner(argv):
        chamadas.append(argv)
        return Proc()
    agente = Orchestrator()
    # sem flag: runner nunca é chamado
    agente.offsec_scan("nmap-portas", "exemplo.local", auth(), "Daniel",
                       runner=runner)
    assert chamadas == []
    # com flag explícita + autorização: executa via runner (teste, sem rede)
    f = agente.offsec_scan("nmap-portas", "exemplo.local", auth(), "Daniel",
                           executar=True, runner=runner)
    assert len(chamadas) == 1 and chamadas[0][-1] == "exemplo.local"
    assert f.evidence["dry_run"] is False
    assert any(r["action"] == "offsec_run" for r in agente.audit.records)
    assert agente.audit.verify()
