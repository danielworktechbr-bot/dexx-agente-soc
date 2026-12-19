import pytest
from datetime import datetime, timedelta, timezone
from dexx_agente_soc import Orchestrator
from dexx_agente_soc.offsec import Authorization, OffSecBlocked, autorizacao_janela_automatica

ALVO = "empresa.exemplo.com.br"
def auth(escopo=None):
    return autorizacao_janela_automatica("OS-1", "Dono", escopo or [ALVO])

def test_tls_dry_run_nao_conecta():
    f = Orchestrator().web_check("tls", ALVO, auth(), "Daniel")
    assert f.evidence["dry_run"] is True and f.risk == 0

def test_tls_certificado_vencendo():
    f = Orchestrator().web_check("tls", ALVO, auth(), "Daniel", executar=True,
        runner=lambda alvo: {"protocolo": "TLSv1.2",
            "valido_ate": (datetime.now(timezone.utc)+timedelta(days=10)).strftime("%b %d %H:%M:%S %Y GMT")})
    assert f.risk >= 40 and any("30 dias" in r for r in f.reasons)

def test_http_sem_cabecalhos_e_cookie():
    dados = {"http": {"status": 200, "location": None, "headers": {}, "cookies": []},
             "https": {"status": 200, "headers": {}, "cookies": ["sessao=1; Path=/"]}}
    f = Orchestrator().web_check("http", ALVO, auth(), "Daniel", executar=True,
                                 runner=lambda alvo: dados)
    assert f.risk >= 70

def test_dns_sem_spf_dmarc_dkim():
    f = Orchestrator().web_check("dns", ALVO, auth(), "Daniel", executar=True,
        runner=lambda alvo, seletor="default": {"spf": [], "dmarc": [], "dkim": [], "seletor_dkim": seletor})
    assert f.risk >= 80

def test_dns_completo_risco_baixo():
    dados = {"spf": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"],
             "dkim": ["v=DKIM1; p=abc"], "seletor_dkim": "default"}
    f = Orchestrator().web_check("dns", ALVO, auth(), "Daniel", executar=True,
                                 runner=lambda alvo, seletor="default": dados)
    assert f.risk == 10

@pytest.mark.parametrize("perfil", ["tls", "http", "dns"])
def test_bloqueio_fora_do_escopo(perfil):
    with pytest.raises(OffSecBlocked):
        Orchestrator().web_check(perfil, ALVO, auth(["outro.exemplo.com"]), "Daniel")

@pytest.mark.parametrize("perfil", ["tls", "http", "dns"])
def test_bloqueio_sem_autorizacao_e_sem_aprovacao(perfil):
    with pytest.raises(OffSecBlocked):
        Orchestrator().web_check(perfil, ALVO, None, "Daniel")
    with pytest.raises(OffSecBlocked):
        Orchestrator().web_check(perfil, ALVO, auth(), "")

def test_bloqueio_fora_da_janela():
    agora = datetime.now(timezone.utc)
    a = Authorization("OS-1", "Dono", [ALVO], agora-timedelta(days=2),
                      agora-timedelta(days=1), escrita=True)
    with pytest.raises(OffSecBlocked):
        Orchestrator().web_check("tls", ALVO, a, "Daniel")

def test_perfil_fora_allowlist_e_alvo_injecao():
    with pytest.raises(OffSecBlocked):
        Orchestrator().web_check("exploit", ALVO, auth(), "Daniel")
    with pytest.raises(OffSecBlocked):
        Orchestrator().web_check("tls", "x;rm -rf", auth(["x;rm -rf"]), "Daniel")

def test_iniciar_com_web_opcional():
    findings = Orchestrator().iniciar(ALVO, auth(), "Daniel", web=["tls", "dns"])
    tools = [f.tool for f in findings]
    assert "web-tls" in tools and "web-dns" in tools

def _runner_erro(exc):
    def runner(alvo, **opcoes):
        raise exc
    return runner

@pytest.mark.parametrize("perfil", ["tls", "http", "dns"])
def test_erro_rede_vira_indisponivel_sem_crash(perfil):
    # Regressão 19/12: TimeoutError em _tls_real derrubava a rodada
    # autônoma inteira com traceback. Agora vira achado declarado.
    agent = Orchestrator()
    f = agent.web_check(perfil, ALVO, auth(), "Daniel", executar=True,
                        runner=_runner_erro(TimeoutError("timed out")))
    assert "INDISPONÍVEL" in f.title
    assert f.risk == 40  # não verificado != seguro (0) nem vuln confirmada
    assert f.evidence["indisponivel"] is True
    assert f.evidence["dry_run"] is False
    assert "TimeoutError" in f.evidence["erro"]
    assert any("Nenhum dado foi inventado" in r for r in f.reasons)
    assert agent.audit.verify() is True
    assert any(r["action"] == "web_indisponivel"
               for r in agent.audit.records)

@pytest.mark.parametrize("exc", [ConnectionRefusedError(111, "recusada"),
                                 OSError("rede inalcançável")])
def test_outros_erros_oserror_tambem_indisponivel(exc):
    f = Orchestrator().web_check("tls", ALVO, auth(), "Daniel",
                                 executar=True, runner=_runner_erro(exc))
    assert "INDISPONÍVEL" in f.title and f.risk == 40

def test_http_e_https_fora_do_ar_indisponivel():
    # _http_real captura por esquema; os dois com erro não pode virar
    # "sem cabeçalhos de segurança" (dado que nunca foi coletado).
    dados = {"http": {"erro": "TimeoutError: timed out"},
             "https": {"erro": "ConnectionRefusedError: recusada"}}
    f = Orchestrator().web_check("http", ALVO, auth(), "Daniel",
                                 executar=True, runner=lambda alvo: dados)
    assert "INDISPONÍVEL" in f.title and f.risk == 40
    assert "TimeoutError" in f.evidence["erro"]

def test_rodada_autonoma_continua_apos_timeout_web(tmp_path):
    from dexx_agente_soc.autonomo import (PlanoAutonomo, RegistroRodadas,
                                          executar_rodada)
    plano = PlanoAutonomo(
        cliente="Lab Proprio", alvos=["192.168.1.5"],
        perfis=["tls", "http", "dns"], autorizacao_ref="LAB-PROPRIO",
        autorizante="Daniel Medeiros", escopo=["192.168.1.5"],
        aprovador="Daniel Medeiros", executar=True)
    agent = Orchestrator()
    r = executar_rodada(agent, plano, RegistroRodadas(tmp_path / "r.json"),
                        runner_web=_runner_erro(TimeoutError("timed out")))
    assert len(r["findings"]) == 3
    assert all("INDISPONÍVEL" in f.title for f in r["findings"])
    assert r["rodada"]["auditoria"]["cadeia_integra"] is True
    assert agent.audit.verify() is True
