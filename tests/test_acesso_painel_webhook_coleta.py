import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dexx_agente_soc.acesso_web import (analisar_acessos_web,
    formatar_acesso_tempo_real, parse_linha_acesso, parse_linha_erro_web)
from dexx_agente_soc.coleta import (ColetaBlocked, PlanoColeta,
    comando_scp, executar_coleta)
from dexx_agente_soc.logs import findings_logs, monitorar_logs_tempo_real
from dexx_agente_soc.orchestrator import Orchestrator
from dexx_agente_soc.painel import (findings_de_relatorio_markdown,
    gerar_painel_html, painel_de_relatorio, salvar_painel)
from dexx_agente_soc.tools import Finding
from dexx_agente_soc.webhook import WebhookBlocked, enviar_alerta_webhook

ACCESS = ('203.0.113.7 - daniel [19/Dec/2026:02:11:01 -0300] '
          '"GET /.env?token=segredo123 HTTP/1.1" 404 153 "-" "curl/8.0"')


def _acesso(ip="203.0.113.7", metodo="GET", caminho="/", status=200):
    return parse_linha_acesso(
        f'{ip} - - [19/Dec/2026:02:11:01 -0300] '
        f'"{metodo} {caminho} HTTP/1.1" {status} 100 "-" "ua"', "access.log")


def test_parser_access_combined_mascara_segredo():
    a = parse_linha_acesso(ACCESS, "access.log")
    assert a["ip"] == "203.0.113.7" and a["usuario"] == "daniel"
    assert a["metodo"] == "GET" and a["caminho"] == "/.env"
    assert a["status"] == 404 and a["ts"] is not None
    assert "segredo123" not in a["caminho_mascarado"]
    assert "ACESSO 203.0.113.7 GET" in formatar_acesso_tempo_real(a)
    assert parse_linha_acesso("linha qualquer") is None


def test_parser_error_nginx_e_apache():
    n = parse_linha_erro_web(
        '2026/12/19 02:13:01 [crit] 1#0: *2 upstream falhou, '
        'client: 198.51.100.20, request: "GET /api HTTP/1.1"', "error.log")
    assert n["servidor"] == "nginx" and n["nivel"] == "crit"
    assert n["ip"] == "198.51.100.20" and n["caminho"] == "/api"
    ap = parse_linha_erro_web(
        "[Fri Dec 19 02:14:01.1 2026] [core:error] [pid 3] "
        "[client 203.0.113.7:51000] AH00124: limite", "error.log")
    assert ap["servidor"] == "apache" and ap["ip"] == "203.0.113.7"


def test_alertas_sensiveis_404_post_500():
    acessos = ([_acesso(caminho=p, status=404)
                for p in ("/.env", "/.git/config", "/phpmyadmin/")]
               + [_acesso(caminho=f"/x{i}", status=404) for i in range(22)]
               + [_acesso(metodo="POST", caminho="/upload.php", status=200)]
               + [_acesso(ip="198.51.100.20", caminho="/api", status=500)
                  for _ in range(4)])
    titulos = [f.title for f in analisar_acessos_web(acessos)]
    assert any("páginas sensíveis" in t for t in titulos)
    assert any("404 em massa" in t for t in titulos)
    assert any("POST suspeito" in t for t in titulos)
    assert any("Status 5xx" in t for t in titulos)


def test_erro_grave_error_log_alerta():
    erro = parse_linha_erro_web(
        "2026/12/19 02:13:01 [emerg] 1#0: bind falhou", "error.log")
    achados = analisar_acessos_web([], [erro])
    assert achados and achados[0].risk >= 85


def test_logs_batch_reconhece_access_e_error(tmp_path):
    access = tmp_path / "access.log"
    access.write_text("\n".join(
        [ACCESS] + [f'203.0.113.7 - - [19/Dec/2026:02:11:0{i} -0300] '
                    f'"GET {p} HTTP/1.1" 404 1 "-" "ua"'
                    for i, p in enumerate(
                        ("/.git/config", "/wp-admin/", "/admin"))]) + "\n")
    agent = Orchestrator()
    findings = findings_logs(agent, [str(access)],
                             autorizacao_ref="LAB", aprovador="Daniel")
    assert findings[0].evidence["acessos_web"] == 4
    assert any("sensíveis" in f.title for f in findings)
    assert agent.audit.verify()


def test_tempo_real_mostra_cada_acesso_e_webhook(tmp_path):
    access = tmp_path / "access.log"
    access.write_text(ACCESS + "\n")
    linhas, hooks = [], []
    r = monitorar_logs_tempo_real(
        Orchestrator(), [str(access)], autorizacao_ref="LAB",
        aprovador="Daniel", desde_inicio=True, intervalo=0.01,
        duracao=0.05, emitir=linhas.append,
        webhook_fn=lambda f: hooks.append(f) or
        {"enviado": True, "status": 204, "destino_host": "hooks.exemplo"})
    assert any("ACESSO 203.0.113.7 GET /.env" in l for l in linhas)
    assert "segredo123" not in "\n".join(linhas)
    assert r["auditoria_integra"]


def test_tempo_real_sem_acessos_esconde_linha(tmp_path):
    access = tmp_path / "access.log"
    access.write_text(ACCESS + "\n")
    linhas = []
    monitorar_logs_tempo_real(
        Orchestrator(), [str(access)], desde_inicio=True, intervalo=0.01,
        duracao=0.03, emitir=linhas.append, mostrar_acessos=False)
    assert not any("ACESSO" in l for l in linhas)


def test_painel_html_escapa_e_sem_externo(tmp_path):
    f = Finding("logs", "<script>alert(1)</script>", 88,
                ["motivo <b>x</b>"], {"fonte": "access.log"}, ["agir"])
    html = gerar_painel_html([f])
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert "http://" not in html and "https://" not in html
    assert "CRÍTICO" in html and "88/100" in html
    destino = salvar_painel([f], tmp_path / "painel.html")
    assert destino.is_file()


def test_painel_de_relatorio_markdown(tmp_path):
    rel = tmp_path / "relatorio.md"
    rel.write_text("# Relatório\n\n## [ALTO] Varredura — risco 72/100 "
                   "(ferramenta: logs)\n\n- motivo um\n- motivo dois\n")
    achados = findings_de_relatorio_markdown(rel.read_text())
    assert achados[0].risk == 72 and achados[0].tool == "logs"
    destino = painel_de_relatorio(rel, tmp_path / "painel.html")
    assert "Varredura" in destino.read_text()


class _Resp:
    status = 204
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def read(self, n=-1): return b""


def test_webhook_env_token_fora_do_retorno():
    capturado = {}
    def opener(req, timeout=None):
        capturado["url"] = req.full_url
        capturado["auth"] = req.get_header("Authorization")
        capturado["body"] = json.loads(req.data.decode())
        return _Resp()
    f = Finding("logs", "[ALTO] Varredura", 72, ["motivo"],
                {"severidade": "ALTO", "fonte": "access.log"}, ["bloquear"])
    env = {"DEXX_ALERTA_WEBHOOK_URL": "https://hooks.exemplo/segredo-url",
           "DEXX_ALERTA_WEBHOOK_TOKEN": "token-secreto"}
    r = enviar_alerta_webhook(f, env=env, opener=opener)
    assert r["enviado"] and r["destino_host"] == "hooks.exemplo"
    assert capturado["auth"] == "Bearer token-secreto"
    assert "Varredura" in capturado["body"]["text"]
    assert "segredo" not in json.dumps(r)


def test_webhook_bloqueios_e_minimo():
    f = Finding("logs", "baixo", 10)
    try:
        enviar_alerta_webhook(f, env={}); assert False
    except WebhookBlocked:
        pass
    try:
        enviar_alerta_webhook(f, env={
            "DEXX_ALERTA_WEBHOOK_URL": "http://hooks.exemplo/x"})
        assert False
    except WebhookBlocked:
        pass
    r = enviar_alerta_webhook(f, env={
        "DEXX_ALERTA_WEBHOOK_URL": "https://hooks.exemplo/x"})
    assert r["ignorado"]


def test_webhook_falha_declara_erro():
    f = Finding("logs", "[ALTO] x", 80)
    r = enviar_alerta_webhook(
        f, env={"DEXX_ALERTA_WEBHOOK_URL": "https://hooks.exemplo/x"},
        opener=lambda req, timeout=None: (_ for _ in ()).throw(
            OSError("sem rede")))
    assert not r["enviado"] and "sem rede" in r["erro"]


def _plano(tmp_path, **kw):
    base = dict(host="servidor.exemplo", usuario="daniel",
                caminho_remoto="/var/log/nginx/access.log",
                destino_local=str(tmp_path / "coletado.log"),
                autorizacao_ref="LAB", autorizante="Daniel",
                escopo=["servidor.exemplo"], aprovador="Daniel")
    base.update(kw)
    return PlanoColeta(**base)


def test_coleta_dry_run_nao_conecta(tmp_path):
    agent = Orchestrator()
    f = executar_coleta(agent, _plano(tmp_path))
    assert f.evidence["dry_run"] is True
    assert "scp" in f.reasons[1] and "BatchMode=yes" in f.reasons[1]
    assert not (tmp_path / "coletado.log").exists()
    assert agent.audit.verify()


def test_coleta_bloqueia_fora_escopo_e_injecao(tmp_path):
    for kw in ({"escopo": ["outro.exemplo"]},
               {"host": "servidor.exemplo;rm -rf /"},
               {"caminho_remoto": "/var/log/../../etc/shadow"},
               {"caminho_remoto": "/var/log/access.log;id"},
               {"aprovador": ""}, {"autorizacao_ref": ""}):
        try:
            comando_scp(_plano(tmp_path, **kw)); assert False, kw
        except ColetaBlocked:
            pass


def test_coleta_executada_com_runner_e_hash(tmp_path):
    destino = tmp_path / "coletado.log"
    def runner(argv, timeout=None):
        assert argv[0] == "scp" and "shell" not in argv
        destino.write_text(ACCESS + "\n")
        class R: returncode = 0; stderr = ""
        return R()
    agent = Orchestrator()
    f = executar_coleta(agent, _plano(tmp_path), executar=True,
                        runner=runner)
    assert f.evidence["bytes"] > 0 and len(f.evidence["sha256"]) == 64
    assert agent.audit.verify()
    # arquivo coletado entra na varredura normal
    findings = findings_logs(agent, [str(destino)],
                             autorizacao_ref="LAB", aprovador="Daniel")
    assert findings[0].evidence["acessos_web"] == 1
