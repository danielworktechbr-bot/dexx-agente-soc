"""Logs em tempo real: tail próprio, alerta imediato sem duplicar,
rotação/truncamento, Ctrl+C limpo, voz opcional e auditoria."""
import json, os
import pytest
from dexx_agente_soc.orchestrator import Orchestrator
from dexx_agente_soc.logs import LogsBlocked, monitorar_logs_tempo_real
from dexx_agente_soc.cli import main

FALHAS = "".join(
    f"Dec 19 02:0{i}:00 lab sshd[1]: Failed password for daniel "
    f"from 203.0.113.7 port 5100{i} ssh2\n" for i in range(6))
SUCESSO = ("Dec 19 02:07:00 lab sshd[1]: Accepted password for daniel "
           "from 203.0.113.7 port 51009 ssh2\n")
USUARIO_NOVO = ("Dec 19 02:08:00 lab useradd[2]: new user: "
                "name=suporte2, UID=1005, GID=1005, "
                "home=/home/suporte2, shell=/bin/bash\n")


def _monitor(agent, log, acoes=(), **kw):
    """Roda o monitor com sleep falso que executa ações entre ciclos."""
    emitidas, fila = [], list(acoes)

    def sleep_falso(_intervalo):
        if fila:
            fila.pop(0)()

    kw.setdefault("max_ciclos", len(acoes) + 1)
    resultado = monitorar_logs_tempo_real(
        agent, [str(log)], autorizacao_ref="LAB-PROPRIO",
        aprovador="Daniel Medeiros", emitir=emitidas.append,
        sleep_fn=sleep_falso, **kw)
    return resultado, "\n".join(emitidas)


def _anexar(log, texto):
    with open(log, "a", encoding="utf-8") as f:
        f.write(texto)


def test_desde_inicio_alerta_e_nao_duplica(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(FALHAS + SUCESSO + USUARIO_NOVO, encoding="utf-8")
    agent = Orchestrator()
    resultado, saida = _monitor(agent, log, acoes=[lambda: None,
                                                   lambda: None],
                                desde_inicio=True)
    assert saida.count("Força bruta SSH de 203.0.113.7") == 1
    assert saida.count("SUCESSO após falhas") == 1
    assert "ALERTA CRÍTICO (risco 88/100)" in saida
    assert "ALERTA ATENÇÃO" in saida
    assert "Monitoramento encerrado" in saida
    assert resultado["alertas_emitidos"] == 3
    assert resultado["risco_max"] == 88
    assert resultado["auditoria_integra"]
    acoes = [r["action"] for r in agent.audit.records]
    assert acoes[0] == "logs_tempo_real_inicio"
    assert acoes.count("logs_tempo_real_alerta") == 3
    assert acoes[-1] == "logs_tempo_real_fim"
    assert agent.audit.verify()
    # auditoria não grava o conteúdo do log
    assert "Failed password" not in json.dumps(agent.audit.records)


def test_tail_so_alerta_linha_nova_e_escalada_reemite(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(USUARIO_NOVO, encoding="utf-8")   # já existia: cala
    agent = Orchestrator()
    mais_falhas = "".join(
        f"Dec 19 02:06:{i:02d} lab sshd[1]: Failed password for "
        f"daniel from 203.0.113.7 port 520{i:02d} ssh2\n"
        for i in range(10))
    resultado, saida = _monitor(agent, log, acoes=[
        lambda: _anexar(log, FALHAS),                # força bruta 58
        lambda: _anexar(log, mais_falhas),
        # ^ 16 falhas na janela: risco sobe p/ 78, reemite escalada
        lambda: _anexar(log, USUARIO_NOVO),          # novo de verdade
        lambda: _anexar(log, USUARIO_NOVO),          # repetido: cala
    ])
    assert saida.count("Usuário novo criado: suporte2") == 1
    assert saida.count("Força bruta SSH") == 2       # inicial + escalada
    assert "risco subiu" in saida
    assert resultado["alertas_emitidos"] == 3


def test_linha_parcial_so_alerta_quando_completa(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    metade = len(USUARIO_NOVO) // 2
    resultado, saida = _monitor(Orchestrator(), log, acoes=[
        lambda: _anexar(log, USUARIO_NOVO[:metade]),   # sem \n ainda
        lambda: _anexar(log, USUARIO_NOVO[metade:]),
    ])
    assert saida.count("Usuário novo criado: suporte2") == 1
    assert resultado["linhas_lidas"] == 1


def test_rotacao_segue_arquivo_novo(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Dec 19 01:00:00 lab cron[1]: rotina ok\n",
                   encoding="utf-8")

    def rotacionar():
        os.replace(log, tmp_path / "auth.log.1")
        log.write_text(USUARIO_NOVO, encoding="utf-8")

    agent = Orchestrator()
    resultado, saida = _monitor(agent, log, acoes=[rotacionar])
    assert "Rotação detectada" in saida
    assert "Usuário novo criado: suporte2" in saida
    motivos = [r["detail"]["motivo"] for r in agent.audit.records
               if r["action"] == "logs_tempo_real_rotacao"]
    assert motivos == ["rotacao"]
    assert resultado["auditoria_integra"]


def test_truncamento_rele_do_inicio(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("x" * 500 + "\n", encoding="utf-8")

    def truncar():
        # mesmo inode, tamanho menor que o offset já lido
        log.write_text(USUARIO_NOVO, encoding="utf-8")

    agent = Orchestrator()
    resultado, saida = _monitor(agent, log, acoes=[truncar],
                                desde_inicio=True)
    assert "Truncamento detectado" in saida
    assert "Usuário novo criado: suporte2" in saida
    assert resultado["alertas_emitidos"] == 1


def test_arquivo_some_e_reaparece(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    agent = Orchestrator()
    resultado, saida = _monitor(agent, log, acoes=[
        lambda: log.unlink(),
        lambda: log.write_text(USUARIO_NOVO, encoding="utf-8"),
    ])
    assert "Arquivo sumiu" in saida
    assert "Arquivo reapareceu" in saida
    assert "Usuário novo criado: suporte2" in saida
    assert resultado["auditoria_integra"]


def test_ctrl_c_encerra_limpo_com_auditoria(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(FALHAS + SUCESSO, encoding="utf-8")

    def ctrl_c():
        raise KeyboardInterrupt

    agent = Orchestrator()
    resultado, saida = _monitor(agent, log, acoes=[ctrl_c],
                                desde_inicio=True, max_ciclos=99)
    assert resultado["motivo_fim"] == "ctrl_c"
    assert "Monitoramento encerrado (Ctrl+C)" in saida
    fim = agent.audit.records[-1]
    assert fim["action"] == "logs_tempo_real_fim"
    assert fim["detail"]["motivo"] == "ctrl_c"
    assert agent.audit.verify()


def test_voz_opcional_so_alto_e_critico(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(FALHAS + SUCESSO + USUARIO_NOVO, encoding="utf-8")
    falados = []
    _monitor(Orchestrator(), log, desde_inicio=True,
             falar_fn=falados.append)
    # força bruta (58) e usuário novo (65) não falam; crítico (88) fala
    assert len(falados) == 1
    assert "CRÍTICO" in falados[0] and "88 de 100" in falados[0]


def test_bloqueios_tempo_real(tmp_path):
    agent = Orchestrator()
    with pytest.raises(LogsBlocked):
        monitorar_logs_tempo_real(agent, [str(tmp_path / "nada.log")])
    with pytest.raises(LogsBlocked):
        monitorar_logs_tempo_real(agent, [str(tmp_path)])       # pasta
    gz = tmp_path / "auth.log.1.gz"; gz.write_bytes(b"\x1f\x8b")
    with pytest.raises(LogsBlocked):
        monitorar_logs_tempo_real(agent, [str(gz)])
    log = tmp_path / "auth.log"; log.write_text("", encoding="utf-8")
    with pytest.raises(LogsBlocked):
        monitorar_logs_tempo_real(agent, [str(log)], intervalo=0)
    with pytest.raises(LogsBlocked):
        monitorar_logs_tempo_real(agent, [str(log)], duracao=-1)


def test_cli_logs_tempo_real(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text(FALHAS + SUCESSO, encoding="utf-8")
    assert main(["logs", str(log), "--tempo-real", "--desde-inicio",
                 "--duracao", "0.3", "--intervalo", "0.05",
                 "--autorizacao-ref", "LAB-PROPRIO",
                 "--aprovar", "Daniel Medeiros"]) == 0
    saida = capsys.readouterr().out
    assert "Monitorando logs em tempo real" in saida
    assert "ALERTA CRÍTICO" in saida
    assert "Monitoramento encerrado" in saida
    # sem --desde-inicio e sem linha nova: nenhum alerta antigo repete
    assert main(["logs", str(log), "--tempo-real",
                 "--duracao", "0.3", "--intervalo", "0.05",
                 "--autorizacao-ref", "LAB-PROPRIO",
                 "--aprovar", "Daniel Medeiros"]) == 0
    assert "ALERTA" not in capsys.readouterr().out
