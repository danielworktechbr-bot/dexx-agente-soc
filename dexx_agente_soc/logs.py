"""Ingestão/varredura de logs LOCAIS com detecção explicável em pt-BR.

Lê arquivo/pasta acessível onde o agente roda: auth.log/syslog,
journal exportado (`journalctl -o export` ou `-o short-iso`),
Windows Security exportado em texto (`wevtutil qe Security /f:text`
ou Visualizador de Eventos > Salvar como texto) e .gz rotacionado.
Nenhuma rede, nenhum comando externo: só leitura do que o operador
apontou, com autorização/aprovador registrados na auditoria hash-chain.

Detecta: força bruta SSH/RDP (falhas agrupadas por origem/usuário em
janela), login com sucesso após falhas da mesma origem, usuário novo,
sudo (uso, shell root, fora do sudoers), serviço/porta escutando novo
no log e erro TLS/certificado. Cada alerta traz severidade, evidência
(linhas de exemplo truncadas e com segredo mascarado) e ação.

Limites honestos: só enxerga log onde o agente roda ou arquivo que o
operador entregar; não coleta de outra máquina sozinho, não lê .evtx
binário (exporte em texto), e ausência de alerta NÃO prova ausência
de ataque (log pode ter sido apagado/rotacionado antes).

Tempo real (`logs --tempo-real`): tail -f próprio em stdlib (polling),
começando do fim do arquivo (ou do início com --desde-inicio), com
rotação (inode novo: lê o resto do arquivo antigo e segue o novo),
truncamento (tamanho menor que o offset: relê do zero), arquivo que
some e reaparece, linha parcial em buffer até o \\n chegar e Ctrl+C
limpo. Alerta sai na hora, em pt-BR com severidade, reusando as
mesmas detecções da varredura; alerta já emitido não duplica — só
volta se o risco subir (ex.: força bruta escalando). Auditoria
hash-chain de início/alertas/rotação/fim, sem gravar o conteúdo do
log. Só arquivo regular (sem pasta/.gz no tempo real) e só onde o
agente roda: não é coleta remota nem SIEM.

Acesso web/serviço: linhas de access.log/error.log Apache/Nginx são
reconhecidas na varredura e no tempo real — cada acesso aparece na
tela na hora (IP, método, página, status) e o agrupado alerta
varredura de páginas sensíveis, 404 em massa, POST suspeito, 5xx e
erro grave. `--sem-acessos` esconde a linha por acesso (alertas ficam).
"""
from __future__ import annotations
import gzip, hashlib, os, re, time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .tools import Finding
from .nmap_parser import _SENSIVEIS
from .acesso_web import (analisar_acessos_web, formatar_acesso_tempo_real,
                         parse_linha_web)

MAX_ARQUIVOS = 20
MAX_LINHAS_POR_ARQUIVO = 200_000
MAX_BYTES_POR_ARQUIVO = 32 * 1024 * 1024
MAX_EVENTOS_TEMPO_REAL = 10_000   # janela de memória do monitor
MAX_BYTES_POR_CICLO = 8 * 1024 * 1024
_EXT_LOG = {".log", ".txt", ".gz", ""}


class LogsBlocked(Exception):
    """Fonte de log ausente/ilegível — nada é inventado para compensar."""


def _mascarar(linha: str) -> str:
    linha = re.sub(r"(?i)(password|senha|token|secret|authorization)"
                   r"(\s*[:=]\s*)\S+", r"\1\2[mascarado]", linha)
    linha = re.sub(r"(?i)(bearer)\s+\S+", r"\1 [mascarado]", linha)
    return linha.strip()[:240]


def _arquivos_de(caminhos) -> tuple[list[Path], list[str]]:
    arquivos, ignorados = [], []
    for bruto in caminhos:
        p = Path(bruto).expanduser()
        if not p.exists():
            raise LogsBlocked(f"log não encontrado: {p}")
        if p.is_dir():
            filhos = sorted(f for f in p.iterdir() if f.is_file())
            uteis = [f for f in filhos
                     if f.suffix.lower() in _EXT_LOG
                     or re.search(r"(auth|syslog|secure|messages|journal|"
                                  r"security)", f.name, re.I)]
            ignorados += [str(f) for f in filhos if f not in uteis]
            arquivos += uteis
        else:
            arquivos.append(p)
    if len(arquivos) > MAX_ARQUIVOS:
        ignorados += [str(f) for f in arquivos[MAX_ARQUIVOS:]]
        arquivos = arquivos[:MAX_ARQUIVOS]
    if not arquivos:
        raise LogsBlocked("nenhum arquivo de log utilizável nos caminhos "
                          "apontados")
    return arquivos, ignorados


def _ler_linhas(p: Path) -> tuple[list[str], dict]:
    try:
        if p.suffix.lower() == ".gz":
            with gzip.open(p, "rb") as f:
                bruto = f.read(MAX_BYTES_POR_ARQUIVO + 1)
        else:
            with open(p, "rb") as f:
                bruto = f.read(MAX_BYTES_POR_ARQUIVO + 1)
    except OSError as e:
        raise LogsBlocked(f"não li o log {p}: {e}")
    truncado_bytes = len(bruto) > MAX_BYTES_POR_ARQUIVO
    bruto = bruto[:MAX_BYTES_POR_ARQUIVO]
    texto = bruto.decode("utf-8", errors="replace")
    linhas = texto.splitlines()
    truncado_linhas = len(linhas) > MAX_LINHAS_POR_ARQUIVO
    if truncado_linhas:
        linhas = linhas[-MAX_LINHAS_POR_ARQUIVO:]  # fica com o mais recente
    meta = {"arquivo": str(p),
            "sha256": hashlib.sha256(bruto).hexdigest(),
            "linhas_lidas": len(linhas),
            "truncado": bool(truncado_bytes or truncado_linhas)}
    return linhas, meta


# --- normalização: journal export e Windows texto viram linhas comuns ---
def _normalizar(linhas: list[str], fonte: str) -> list[dict]:
    """Retorna eventos {ts|None, texto, fonte, ordem}."""
    eventos, bloco_journal, bloco_win = [], {}, None

    def fechar_journal():
        if bloco_journal.get("MESSAGE"):
            ts = None
            bruto = bloco_journal.get("__REALTIME_TIMESTAMP", "")
            if bruto.isdigit():
                ts = datetime.fromtimestamp(int(bruto) / 1e6,
                                            tz=timezone.utc)
            eventos.append({"ts": ts, "texto": bloco_journal["MESSAGE"],
                            "fonte": fonte, "ordem": len(eventos)})

    def fechar_win():
        if bloco_win and bloco_win.get("event_id"):
            campos = " ".join(f"{k}={v}" for k, v in bloco_win.items())
            eventos.append({"ts": bloco_win.get("_ts"),
                            "texto": f"windows {campos}",
                            "fonte": fonte, "ordem": len(eventos)})

    for linha in linhas:
        m = re.match(r"^([A-Z_]+)=(.*)$", linha)
        if m and m.group(1) in ("MESSAGE", "__REALTIME_TIMESTAMP",
                                "_SYSTEMD_UNIT", "_HOSTNAME", "PRIORITY"):
            bloco_journal[m.group(1)] = m.group(2)
            continue
        if not linha.strip() and bloco_journal:
            fechar_journal(); bloco_journal = {}
            continue
        m_id = re.search(r"Event ID:\s*(\d+)", linha)
        if m_id:
            fechar_win()
            bloco_win = {"event_id": m_id.group(1)}
            continue
        if bloco_win is not None:
            m_campo = re.match(r"\s*(Account Name|Source Network Address|"
                               r"IpAddress|Logon Type|Target Account Name|"
                               r"Service Name|Service File Name|Date):\s*(.+)",
                               linha)
            if m_campo:
                chave = {"Account Name": "usuario",
                         "Target Account Name": "usuario_alvo",
                         "Source Network Address": "ip",
                         "IpAddress": "ip", "Logon Type": "tipo_logon",
                         "Service Name": "servico",
                         "Service File Name": "arquivo_servico"}.get(
                             m_campo.group(1))
                if chave and m_campo.group(2).strip() not in ("-", ""):
                    bloco_win.setdefault(chave, m_campo.group(2).strip())
                continue
            if re.match(r"^(Event\[\d+\]|Log Name:|Source:|Computer:)",
                        linha):
                continue
        eventos.append({"ts": _parse_ts(linha), "texto": linha,
                        "fonte": fonte, "ordem": len(eventos)})
    fechar_journal(); fechar_win()
    return eventos


_MESES = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _parse_ts(linha: str):
    m = re.search(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", linha)
    if m:
        try:
            return datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}") \
                .replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    m = re.match(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})",
                 linha)
    if m and m.group(1) in _MESES:
        # syslog clássico não traz ano: usa o ano corrente e o relatório
        # declara isso; a janela de minutos continua válida no mesmo dia.
        agora = datetime.now(timezone.utc)
        try:
            return datetime(agora.year, _MESES[m.group(1)], int(m.group(2)),
                            int(m.group(3)), int(m.group(4)),
                            int(m.group(5)), tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


# --- padrões de detecção -------------------------------------------------
_IP = r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{4,})"
_RE_FALHA_SSH = re.compile(
    r"(Failed (?:password|publickey) for (?:invalid user )?(\S+) from "
    + _IP + r"|Invalid user (\S+) from " + _IP +
    r"|authentication failure;.*rhost=" + _IP + r"(?:.*user=(\S+))?)")
_RE_SUCESSO_SSH = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from " + _IP)
_RE_WIN = re.compile(r"^windows event_id=(\d+)(.*)$")
_RE_USUARIO_NOVO = re.compile(
    r"(useradd\[\d+\]: new user: name=([\w.-]+)|"
    r"adduser\[\d+\]: (?:New user|Adding new user) [`']?([\w.-]+)|"
    r"new user: name=([\w.-]+))")
_RE_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+)\s+:.*COMMAND=(.+)$")
_RE_SUDO_NEGADO = re.compile(
    r"sudo(?:\[\d+\])?:\s+(\S+)\s+:.*(NOT in sudoers|"
    r"authentication failure|incorrect password)")
_RE_ESCUTANDO = re.compile(
    r"((?:Server )?listening on (?:\S+ )?port (\d{1,5})|"
    r"Listening on .*[: ](\d{1,5})\b|"
    r"Started ([\w@.-]+\.service)|"
    r"systemd\[\d+\]: Started (.+?)(?:\.|\s*$))", re.I)
_RE_TLS = re.compile(
    r"((?:ssl|tls)[^\n]{0,60}(?:handshake (?:failed|failure|error)|"
    r"error|alert|certificate (?:expired|verify failed|has expired))|"
    r"certificate has expired|SSL_accept error|"
    r"schannel[^\n]{0,40}(?:error|fatal alert))", re.I)


def _severidade(risco: int) -> str:
    return ("CRÍTICO" if risco >= 85 else "ALTO" if risco >= 70 else
            "ATENÇÃO" if risco >= 40 else "INFO")


def _alerta(titulo, risco, motivos, evidencia, acoes) -> Finding:
    sev = _severidade(risco)
    return Finding("logs", f"[{sev}] {titulo}", risco, motivos,
                   {**evidencia, "severidade": sev, "perfil": "logs",
                    "alvo": evidencia.get("fonte", "log local"),
                    "dry_run": False}, acoes)


def _janela_maxima(eventos, janela_min: int) -> int:
    """Maior nº de eventos dentro da janela (sem ts: total, declarado)."""
    com_ts = sorted(e["ts"] for e in eventos if e["ts"])
    if len(com_ts) < 2:
        return len(eventos)
    melhor, i = 1, 0
    for j, ts in enumerate(com_ts):
        while ts - com_ts[i] > timedelta(minutes=janela_min):
            i += 1
        melhor = max(melhor, j - i + 1)
    return melhor


def analisar_eventos(eventos, limite_falhas: int = 5,
                     janela_minutos: int = 10) -> list[Finding]:
    falhas = defaultdict(list)    # (serviço, ip, usuário) -> eventos
    sucessos = []
    achados: list[Finding] = []
    tls_eventos, escutando = [], {}
    sudos, sudos_negados, servicos_iniciados = {}, {}, {}
    acessos_web, erros_web = [], []

    for e in eventos:
        texto = e["texto"]
        web = parse_linha_web(texto, e["fonte"])
        if web:
            (acessos_web if web["tipo"] == "web_acesso"
             else erros_web).append(web)
            continue
        m = _RE_FALHA_SSH.search(texto)
        if m:
            usuario = m.group(2) or m.group(4) or m.group(7) or "?"
            ip = m.group(3) or m.group(5) or m.group(6) or "?"
            falhas[("SSH", ip, usuario)].append(e)
            continue
        m = _RE_SUCESSO_SSH.search(texto)
        if m:
            sucessos.append(("SSH", m.group(2), m.group(1), e))
            continue
        m = _RE_WIN.match(texto)
        if m:
            eid, resto = m.group(1), m.group(2)
            campo = dict(re.findall(r"(\w+)=(\S+)", resto))
            usuario = campo.get("usuario", "?")
            ip = campo.get("ip", "?")
            tipo = campo.get("tipo_logon", "")
            servico = "RDP" if tipo == "10" else "Windows"
            if eid == "4625":
                falhas[(servico, ip, usuario)].append(e)
            elif eid == "4624" and tipo in ("2", "3", "10", ""):
                sucessos.append((servico, ip, usuario, e))
            elif eid == "4720":
                alvo = campo.get("usuario_alvo", usuario)
                achados.append(_alerta(
                    f"Usuário novo criado no Windows: {alvo}", 65,
                    ["Evento 4720 (conta de usuário criada) no log "
                     "exportado. Criação fora de processo conhecido é "
                     "persistência clássica."],
                    {"fonte": e["fonte"], "usuario": alvo,
                     "exemplos": [_mascarar(texto)]},
                    ["Confirmar quem criou e por quê; se não reconhecer, "
                     "desativar a conta e trocar senhas de admin."]))
            elif eid == "7045":
                serv = campo.get("servico", "?")
                achados.append(_alerta(
                    f"Serviço novo instalado no Windows: {serv}", 70,
                    ["Evento 7045 (serviço instalado). Serviço novo fora "
                     "de instalação conhecida pode ser persistência."],
                    {"fonte": e["fonte"], "servico": serv,
                     "exemplos": [_mascarar(texto)]},
                    ["Confrontar com o que foi instalado; serviço "
                     "desconhecido = investigar binário e origem."]))
            continue
        m = _RE_USUARIO_NOVO.search(texto)
        if m:
            usuario = m.group(2) or m.group(3) or m.group(4)
            uid0 = bool(re.search(r"UID=0\b|uid=0\b", texto))
            achados.append(_alerta(
                f"Usuário novo criado: {usuario}", 90 if uid0 else 65,
                ["Criação de conta registrada no log"
                 + (" com UID=0 (equivalente a root) — crítico."
                    if uid0 else ". Fora de processo conhecido, é "
                    "persistência clássica.")],
                {"fonte": e["fonte"], "usuario": usuario,
                 "exemplos": [_mascarar(texto)]},
                ["Confirmar quem criou e por quê; se não reconhecer, "
                 "travar a conta (usermod -L) e auditar sudoers."]))
            continue
        m = _RE_SUDO_NEGADO.search(texto)
        if m:
            sudos_negados.setdefault(m.group(1), []).append(e)
            continue
        m = _RE_SUDO.search(texto)
        if m:
            sudos.setdefault((m.group(1), m.group(2).strip()),
                             []).append(e)
            continue
        m = _RE_ESCUTANDO.search(texto)
        if m:
            porta = m.group(2) or m.group(3)
            servico = m.group(4) or m.group(5)
            chave = (e["fonte"], porta or servico)
            escutando.setdefault(chave, (porta, servico, e))
            continue
        if _RE_TLS.search(texto):
            tls_eventos.append(e)

    # força bruta: falhas agrupadas por serviço/origem/usuário
    for (servico, ip, usuario), evs in sorted(
            falhas.items(), key=lambda kv: -len(kv[1])):
        na_janela = _janela_maxima(evs, janela_minutos)
        com_ts = sum(1 for e in evs if e["ts"])
        if na_janela < limite_falhas and len(evs) < limite_falhas:
            continue
        base = max(na_janela, min(len(evs), limite_falhas))
        risco = 90 if base >= 50 else 78 if base >= 10 else 58
        janela_txt = (f"{na_janela} falhas em até {janela_minutos} min"
                      if com_ts >= 2 else
                      f"{len(evs)} falhas no arquivo (sem timestamp "
                      "legível p/ janela)")
        achados.append(_alerta(
            f"Força bruta {servico} de {ip} contra '{usuario}'", risco,
            [f"{len(evs)} login(s) falho(s) {servico} da origem {ip} "
             f"para o usuário '{usuario}' ({janela_txt}). Padrão de "
             "tentativa automatizada de senha."],
            {"fonte": evs[0]["fonte"], "servico": servico, "ip": ip,
             "usuario": usuario, "falhas_total": len(evs),
             "falhas_na_janela": na_janela,
             "exemplos": [_mascarar(e["texto"]) for e in evs[:3]]},
            [f"Bloquear {ip} no firewall/fail2ban e confirmar se o "
             f"{servico} precisa estar exposto.",
             "Exigir chave/MFA e desativar login por senha onde der.",
             "Conferir se houve sucesso depois (alerta próprio abaixo)."]))

    # sucesso após falhas da mesma origem/usuário
    for servico, ip, usuario, e in sucessos:
        anteriores = [f for (s, i, u), evs in falhas.items()
                      if i == ip and u == usuario for f in evs
                      if (f["ts"] and e["ts"] and f["ts"] <= e["ts"])
                      or (not (f["ts"] and e["ts"])
                          and f["fonte"] == e["fonte"]
                          and f["ordem"] < e["ordem"])]
        if len(anteriores) >= 3:
            achados.append(_alerta(
                f"Login {servico} com SUCESSO após falhas: '{usuario}' "
                f"de {ip}", 88,
                [f"{len(anteriores)} falha(s) da mesma origem/usuário "
                 "antes deste sucesso. Pode ser o dono acertando a "
                 "senha — ou a força bruta que funcionou. Tratar como "
                 "suspeito até confirmar."],
                {"fonte": e["fonte"], "servico": servico, "ip": ip,
                 "usuario": usuario,
                 "falhas_antes": len(anteriores),
                 "exemplos": [_mascarar(e["texto"])]},
                ["Confirmar com o dono AGORA; se não foi ele, trocar a "
                 "senha, revogar sessões/chaves e isolar a máquina."]))

    for (fonte, _), (porta, servico, e) in sorted(escutando.items()):
        if porta:
            risco_base, sinal, acao = _SENSIVEIS.get(
                int(porta), (45, "Porta escutando registrada no log",
                             "Confirmar se o serviço é esperado e se "
                             "precisa estar acessível na rede"))
            achados.append(_alerta(
                f"Serviço escutando na porta {porta} (log)",
                max(risco_base, 45),
                [f"O log registra serviço escutando na porta {porta}. "
                 f"{sinal}."],
                {"fonte": fonte, "porta": int(porta),
                 "exemplos": [_mascarar(e["texto"])]}, [acao + "."]))
        elif servico:
            servicos_iniciados.setdefault(servico, e)
    if servicos_iniciados:
        nomes = sorted(servicos_iniciados)
        achados.append(_alerta(
            f"Serviços iniciados no log ({len(nomes)})", 45,
            ["Serviço iniciado registrado no log: "
             + ", ".join(nomes[:15])
             + (f" e mais {len(nomes) - 15}." if len(nomes) > 15 else ".")
             + " Sem linha de base anterior, 'novo' = visto nesta "
             "varredura; na rodada autônoma o antes/depois separa o "
             "que realmente apareceu."],
            {"fonte": servicos_iniciados[nomes[0]]["fonte"],
             "servicos": nomes[:30]},
            ["Confrontar com o inventário esperado de serviços."]))

    for usuario, evs in sorted(sudos_negados.items()):
        achados.append(_alerta(
            f"Sudo negado para {usuario} ({len(evs)}x)", 65,
            ["Tentativa(s) de sudo sem permissão ou com senha errada "
             "registrada(s) no log."],
            {"fonte": evs[0]["fonte"], "usuario": usuario,
             "total": len(evs),
             "exemplos": [_mascarar(e["texto"]) for e in evs[:3]]},
            ["Confirmar se foi o próprio usuário; se não, tratar "
             "como tentativa de escalação."]))
    for (usuario, comando), evs in sorted(sudos.items()):
        shell_root = bool(re.search(
            r"(?:^|/)(?:bash|sh|zsh|fish)\b|su\s+-?\s*$", comando))
        achados.append(_alerta(
            f"Sudo por {usuario} ({len(evs)}x): {comando[:60]}",
            60 if shell_root else 40,
            ["Comando executado com privilégio via sudo"
             + (" abrindo shell — o que vem depois some do log de "
                "comandos." if shell_root else ".")],
            {"fonte": evs[0]["fonte"], "usuario": usuario,
             "comando": comando[:160], "total": len(evs),
             "exemplos": [_mascarar(e["texto"]) for e in evs[:3]]},
            ["Confrontar com manutenção conhecida; sudo fora de "
             "janela/usuário esperado = investigar."]))
    if tls_eventos:
        expirado = any("expired" in e["texto"].lower()
                       for e in tls_eventos)
        achados.append(_alerta(
            f"Erros TLS/certificado no log ({len(tls_eventos)})",
            65 if expirado else 50,
            [f"{len(tls_eventos)} erro(s) de TLS/handshake"
             + (" incluindo certificado EXPIRADO" if expirado else "")
             + ". Pode ser cliente antigo, varredura, MITM ou "
             "certificado vencido derrubando serviço."],
            {"fonte": tls_eventos[0]["fonte"],
             "total": len(tls_eventos),
             "exemplos": [_mascarar(e["texto"])
                          for e in tls_eventos[:3]]},
            ["Renovar certificado vencido; investigar origem se o "
             "erro for de handshake repetido do mesmo IP."]))

    achados += analisar_acessos_web(acessos_web, erros_web)
    return sorted(achados, key=lambda f: -f.risk)


def findings_logs(agent, caminhos, autorizacao_ref: str = "",
                  aprovador: str = "", limite_falhas: int = 5,
                  janela_minutos: int = 10) -> list[Finding]:
    """Varre logs locais apontados pelo operador. Auditoria hash-chain
    registra fontes (SHA-256), linhas, autorização e aprovador — nunca
    o conteúdo inteiro do log."""
    arquivos, ignorados = _arquivos_de(caminhos)
    eventos, fontes = [], []
    for p in arquivos:
        linhas, meta = _ler_linhas(p)
        fontes.append(meta)
        eventos += _normalizar(linhas, str(p))
    achados = analisar_eventos(eventos, limite_falhas, janela_minutos)
    total_acessos_web = sum(1 for e in eventos
                            if parse_linha_web(e["texto"], e["fonte"]))
    agent.audit.append("logs_varredura", {
        "fontes": fontes, "ignorados": ignorados[:20],
        "eventos": len(eventos), "acessos_web": total_acessos_web, "alertas": len(achados),
        "risco_max": max((f.risk for f in achados), default=0),
        "autorizacao_ref": autorizacao_ref, "aprovador": aprovador,
        "limite_falhas": limite_falhas, "janela_minutos": janela_minutos})
    resumo = Finding(
        "logs",
        f"Varredura de logs locais — {len(achados)} alerta(s) em "
        f"{len(eventos)} evento(s)",
        max((f.risk for f in achados), default=0),
        [f"Fontes lidas: {', '.join(f['arquivo'] for f in fontes)}.",
         f"Acessos/erros web reconhecidos: {total_acessos_web}.",
         "Só log onde o agente roda ou arquivo entregue pelo operador; "
         "ausência de alerta não prova ausência de ataque (log pode "
         "ter rotacionado/apagado)."]
        + ([f"{len(ignorados)} arquivo(s) ignorado(s) na pasta/limite "
            f"de {MAX_ARQUIVOS}." ] if ignorados else [])
        + ([f"Fonte truncada no limite de leitura: {f['arquivo']} "
            "(ficou o trecho mais recente)."
            for f in fontes if f["truncado"]]),
        {"perfil": "logs", "alvo": fontes[0]["arquivo"],
         "fontes": fontes, "eventos": len(eventos),
         "acessos_web": total_acessos_web,
         "total_alertas": len(achados), "dry_run": False},
        ["Tratar alertas ALTO/CRÍTICO primeiro; repetir na rodada "
         "autônoma para antes/depois."])
    return [resumo] + achados


# --- monitoramento em tempo real (tail -f próprio, stdlib) ---------------
_ICONES_SEVERIDADE = {"CRÍTICO": "🔴", "ALTO": "🟠",
                      "ATENÇÃO": "🟡", "INFO": "🔵"}


def _chave_alerta(finding: Finding) -> str:
    """Identidade estável do alerta p/ não duplicar no tempo real.

    Título sem severidade e sem contadores que crescem a cada linha
    nova (ex.: 'Sudo por daniel (3x)', 'Erros TLS (7)'), mais os
    campos-chave da evidência. O mesmo padrão repetido mantém a
    chave; só reemite se o risco subir acima do já emitido.
    """
    titulo = re.sub(r"^\[[^\]]+\]\s*", "", finding.title)
    titulo = re.sub(r"\(\d+x?\)", "", titulo)
    titulo = re.sub(r"\s+", " ", titulo).strip().lower()
    ev = finding.evidence or {}
    partes = [titulo]
    for campo in ("servico", "ip", "usuario", "porta", "comando"):
        if ev.get(campo) not in (None, ""):
            partes.append(f"{campo}={ev[campo]}")
    if ev.get("servicos"):
        partes.append("servicos=" + ",".join(sorted(ev["servicos"])))
    return "|".join(partes)


def _formatar_alerta_tempo_real(finding: Finding, escalada: bool = False,
                                agora: datetime | None = None) -> list[str]:
    sev = (finding.evidence or {}).get("severidade") or \
        _severidade(finding.risk)
    titulo = re.sub(r"^\[[^\]]+\]\s*", "", finding.title)
    hora = (agora or datetime.now()).strftime("%H:%M:%S")
    linhas = [f"[{hora}] {_ICONES_SEVERIDADE.get(sev, '⚪')} "
              f"ALERTA {sev} (risco {finding.risk}/100)"
              + (" — risco subiu" if escalada else "") + f": {titulo}"]
    if finding.reasons:
        linhas.append(f"  {finding.reasons[0]}")
    if finding.next_steps:
        linhas.append(f"  Ação: {finding.next_steps[0]}")
    return linhas


class _FonteTempoReal:
    """Um arquivo vigiado: handle aberto, offset, inode e buffers."""

    def __init__(self, caminho: Path, desde_inicio: bool):
        self.caminho = caminho
        self.handle = open(caminho, "rb")
        st = os.fstat(self.handle.fileno())
        self.inode = st.st_ino
        self.tamanho_inicial = st.st_size
        self.offset = 0 if desde_inicio else st.st_size
        self.buffer_bytes = b""
        self.pendentes: list[str] = []   # bloco journal/Windows aberto
        self.ausente = False

    def fechar(self):
        try:
            self.handle.close()
        except OSError:
            pass


def _linhas_completas(fonte: _FonteTempoReal, dados: bytes,
                      final: bool = False) -> list[str]:
    """Bytes novos -> linhas; rabo sem \\n fica em buffer (linha parcial
    de quem está escrevendo não vira evento pela metade)."""
    fonte.buffer_bytes += dados
    if final:
        bruto, fonte.buffer_bytes = fonte.buffer_bytes, b""
        return bruto.decode("utf-8", errors="replace").splitlines()
    partes = fonte.buffer_bytes.split(b"\n")
    fonte.buffer_bytes = partes.pop()   # parcial (ou vazio)
    return [p.decode("utf-8", errors="replace").rstrip("\r")
            for p in partes]


def _eventos_novos(fonte: _FonteTempoReal, linhas: list[str],
                   final: bool = False) -> list[dict]:
    """Normaliza sem quebrar bloco journal/Windows cortado entre ciclos:
    bloco ainda aberto fica pendente até fechar (ou até o fim)."""
    fonte.pendentes += linhas
    if not final and fonte.pendentes:
        segurar = len(fonte.pendentes)
        # Windows: último bloco Event ID ainda pode receber campos.
        for i in range(len(fonte.pendentes) - 1, -1, -1):
            if re.search(r"Event ID:\s*\d+", fonte.pendentes[i]):
                inicio_bloco = i
                for j in range(i - 1, max(-1, i - 4), -1):
                    if re.match(r"Event\[\d+\]:", fonte.pendentes[j]):
                        inicio_bloco = j
                        break
                segurar = min(segurar, inicio_bloco)
                break
        # Journal export: pares CHAVE=valor após a última linha vazia.
        ultimo_vazio = max((i for i, l in enumerate(fonte.pendentes)
                            if not l.strip()), default=-1)
        for i in range(ultimo_vazio + 1, len(fonte.pendentes)):
            if re.match(r"(MESSAGE|__REALTIME_TIMESTAMP|_SYSTEMD_UNIT|"
                        r"_HOSTNAME|PRIORITY)=", fonte.pendentes[i]):
                segurar = min(segurar, i)
                break
        prontas, fonte.pendentes = (fonte.pendentes[:segurar],
                                    fonte.pendentes[segurar:])
    else:
        prontas, fonte.pendentes = fonte.pendentes, []
    if not prontas:
        return []
    return _normalizar(prontas, str(fonte.caminho))


def monitorar_logs_tempo_real(agent, caminhos, autorizacao_ref: str = "",
                              aprovador: str = "",
                              limite_falhas: int = 5,
                              janela_minutos: int = 10,
                              intervalo: float = 0.5,
                              duracao: float | None = None,
                              desde_inicio: bool = False,
                              emitir=None, falar_fn=None,
                              mostrar_acessos: bool = True,
                              webhook_fn=None,
                              sleep_fn=time.sleep,
                              max_ciclos: int | None = None) -> dict:
    """Vigia arquivo(s) de log e alerta na hora quando padrão novo surge.

    Começa do fim do arquivo (alertas antigos não repetem), salvo
    `desde_inicio`. Polling stdlib com rotação/truncamento/ausência
    tratados e Ctrl+C limpo (retorna resumo, não estoura). Detecções
    são as mesmas de `analisar_eventos`; alerta já emitido só volta
    se o risco subir. `falar_fn(texto)` opcional fala ALTO/CRÍTICO.
    Auditoria: início, cada alerta, rotação/truncamento e fim —
    título/risco/fonte, nunca o conteúdo do log.
    """
    if not (0 < intervalo <= 60):
        raise LogsBlocked("intervalo de polling deve estar entre "
                          "0 e 60 segundos")
    if duracao is not None and duracao <= 0:
        raise LogsBlocked("duração deve ser positiva (segundos)")
    if limite_falhas < 1 or janela_minutos < 1:
        raise LogsBlocked("limite de falhas/janela devem ser positivos")
    emitir = emitir or (lambda linha: print(linha, flush=True))
    fontes: list[_FonteTempoReal] = []
    try:
        for bruto in caminhos:
            p = Path(bruto).expanduser()
            if not p.exists():
                raise LogsBlocked(f"log não encontrado: {p}")
            if p.is_dir():
                raise LogsBlocked(
                    f"tempo real vigia arquivo, não pasta: {p} "
                    "(aponte o auth.log/syslog direto)")
            if p.suffix.lower() == ".gz":
                raise LogsBlocked(
                    f"tempo real não segue .gz rotacionado: {p} "
                    "(vigie o arquivo ativo, ex.: /var/log/auth.log)")
            try:
                fontes.append(_FonteTempoReal(p, desde_inicio))
            except OSError as e:
                raise LogsBlocked(f"não abri o log {p}: {e} "
                                  "(auth.log pode pedir sudo p/ leitura)")
    except LogsBlocked:
        for f in fontes:
            f.fechar()
        raise
    if not fontes:
        raise LogsBlocked("nenhum arquivo de log apontado")

    agent.audit.append("logs_tempo_real_inicio", {
        "fontes": [{"arquivo": str(f.caminho),
                    "tamanho_inicial": f.tamanho_inicial,
                    "offset_inicial": f.offset} for f in fontes],
        "desde_inicio": desde_inicio, "intervalo": intervalo,
        "limite_falhas": limite_falhas, "janela_minutos": janela_minutos,
        "autorizacao_ref": autorizacao_ref, "aprovador": aprovador,
        "voz": bool(falar_fn), "mostrar_acessos": mostrar_acessos,
        "webhook": bool(webhook_fn)})
    emitir("Monitorando logs em tempo real: "
           + ", ".join(str(f.caminho) for f in fontes)
           + (" (desde o início do arquivo)" if desde_inicio else
              " (do fim do arquivo — só linha nova alerta)")
           + ". Ctrl+C para parar.")

    eventos: list[dict] = []
    emitidos: dict[str, int] = {}       # chave -> maior risco já emitido
    ordem_global = 0
    linhas_lidas = alertas_emitidos = risco_max = 0
    motivo_fim = "duracao" if duracao else "max_ciclos"
    inicio = time.monotonic()

    def processar(novos: list[dict]):
        nonlocal ordem_global, alertas_emitidos, risco_max
        if not novos:
            return
        for e in novos:
            e["ordem"] = ordem_global
            ordem_global += 1
            if mostrar_acessos:
                web = parse_linha_web(e["texto"], e["fonte"])
                if web:
                    emitir(formatar_acesso_tempo_real(web))
        eventos.extend(novos)
        if len(eventos) > MAX_EVENTOS_TEMPO_REAL:
            del eventos[:-MAX_EVENTOS_TEMPO_REAL]
        for achado in analisar_eventos(eventos, limite_falhas,
                                       janela_minutos):
            chave = _chave_alerta(achado)
            anterior = emitidos.get(chave)
            if anterior is not None and achado.risk <= anterior:
                continue    # já emitido, sem escalada: não duplica
            emitidos[chave] = achado.risk
            alertas_emitidos += 1
            risco_max = max(risco_max, achado.risk)
            for linha in _formatar_alerta_tempo_real(
                    achado, escalada=anterior is not None):
                emitir(linha)
            ev = achado.evidence or {}
            agent.audit.append("logs_tempo_real_alerta", {
                "titulo": achado.title, "risco": achado.risk,
                "severidade": ev.get("severidade"),
                "fonte": ev.get("fonte"),
                "chave_sha256": hashlib.sha256(
                    chave.encode()).hexdigest(),
                "escalada": anterior is not None})
            if webhook_fn:
                try:
                    resultado_hook = webhook_fn(achado)
                except Exception as exc:  # webhook nunca derruba o monitor
                    resultado_hook = {"enviado": False,
                                      "erro": f"{type(exc).__name__}: {exc}"}
                if not resultado_hook.get("ignorado"):
                    agent.audit.append("logs_tempo_real_webhook", {
                        "titulo": achado.title, "risco": achado.risk,
                        **{k: resultado_hook.get(k) for k in
                           ("enviado", "status", "erro", "destino_host")}})
                    if resultado_hook.get("enviado"):
                        emitir("  📲 Alerta enviado ao webhook "
                               f"({resultado_hook.get('destino_host')}).")
                    else:
                        emitir("  ⚠️ Webhook NÃO entregou: "
                               f"{resultado_hook.get('erro', 'sem detalhe')}")
            if falar_fn and achado.risk >= 70:
                titulo = re.sub(r"^\[[^\]]+\]\s*", "", achado.title)
                try:
                    falar_fn(f"Alerta {ev.get('severidade', '')}. "
                             f"{titulo}. Risco {achado.risk} de 100.")
                except Exception:
                    pass    # voz é opcional; alerta em texto já saiu

    def ler_fonte(fonte: _FonteTempoReal, final: bool = False):
        nonlocal linhas_lidas
        try:
            st = fonte.caminho.stat()
        except OSError:
            st = None
        if st is None:
            if not fonte.ausente:
                fonte.ausente = True
                emitir(f"Arquivo sumiu (rotação?): {fonte.caminho} — "
                       "aguardando reaparecer…")
                agent.audit.append("logs_tempo_real_rotacao", {
                    "arquivo": str(fonte.caminho), "motivo": "ausente"})
            return
        if fonte.ausente:
            fonte.ausente = False
            fonte.fechar()
            try:
                fonte.handle = open(fonte.caminho, "rb")
            except OSError:
                fonte.ausente = True
                return
            fonte.inode = os.fstat(fonte.handle.fileno()).st_ino
            fonte.offset = 0
            fonte.buffer_bytes = b""
            emitir(f"Arquivo reapareceu, seguindo do início: "
                   f"{fonte.caminho}")
            agent.audit.append("logs_tempo_real_rotacao", {
                "arquivo": str(fonte.caminho), "motivo": "reapareceu"})
        elif st.st_ino != fonte.inode:
            # Rotação: drena o resto do arquivo antigo antes de trocar.
            try:
                fonte.handle.seek(fonte.offset)
                resto = fonte.handle.read(MAX_BYTES_POR_CICLO)
            except OSError:
                resto = b""
            if resto:
                linhas = _linhas_completas(fonte, resto, final=True)
                linhas_lidas += len(linhas)
                processar(_eventos_novos(fonte, linhas, final=True))
            fonte.fechar()
            try:
                fonte.handle = open(fonte.caminho, "rb")
            except OSError:
                fonte.ausente = True
                return
            fonte.inode = os.fstat(fonte.handle.fileno()).st_ino
            fonte.offset = 0
            fonte.buffer_bytes = b""
            fonte.pendentes = []
            emitir(f"Rotação detectada, seguindo o arquivo novo: "
                   f"{fonte.caminho}")
            agent.audit.append("logs_tempo_real_rotacao", {
                "arquivo": str(fonte.caminho), "motivo": "rotacao"})
        elif st.st_size < fonte.offset:
            fonte.offset = 0
            fonte.buffer_bytes = b""
            emitir(f"Truncamento detectado, relendo do início: "
                   f"{fonte.caminho}")
            agent.audit.append("logs_tempo_real_rotacao", {
                "arquivo": str(fonte.caminho), "motivo": "truncamento"})
        try:
            fonte.handle.seek(fonte.offset)
            dados = fonte.handle.read(MAX_BYTES_POR_CICLO)
            fonte.offset = fonte.handle.tell()
        except OSError:
            return
        if dados or final:
            linhas = _linhas_completas(fonte, dados, final=final)
            linhas_lidas += len(linhas)
            processar(_eventos_novos(fonte, linhas, final=final))

    ciclos = 0
    try:
        while True:
            for fonte in fontes:
                ler_fonte(fonte)
            ciclos += 1
            if max_ciclos is not None and ciclos >= max_ciclos:
                motivo_fim = "max_ciclos"
                break
            if duracao is not None and \
                    time.monotonic() - inicio >= duracao:
                motivo_fim = "duracao"
                break
            sleep_fn(intervalo)
    except KeyboardInterrupt:
        motivo_fim = "ctrl_c"
    finally:
        # Última leitura: linha parcial/bloco aberto não se perde.
        for fonte in fontes:
            try:
                ler_fonte(fonte, final=True)
            except Exception:
                pass
            fonte.fechar()
    duracao_real = round(time.monotonic() - inicio, 3)
    agent.audit.append("logs_tempo_real_fim", {
        "motivo": motivo_fim, "linhas_lidas": linhas_lidas,
        "eventos": ordem_global, "alertas_emitidos": alertas_emitidos,
        "risco_max": risco_max, "duracao_seg": duracao_real,
        "autorizacao_ref": autorizacao_ref, "aprovador": aprovador})
    rotulo = {"ctrl_c": "Ctrl+C", "duracao": "duração cumprida",
              "max_ciclos": "ciclos cumpridos"}.get(motivo_fim, motivo_fim)
    emitir(f"Monitoramento encerrado ({rotulo}): {linhas_lidas} "
           f"linha(s) lida(s), {alertas_emitidos} alerta(s) emitido(s), "
           f"risco máximo {risco_max}/100. Auditoria hash-chain "
           f"{'íntegra' if agent.audit.verify() else 'QUEBRADA'}.")
    return {"motivo_fim": motivo_fim, "linhas_lidas": linhas_lidas,
            "eventos": ordem_global, "alertas_emitidos": alertas_emitidos,
            "risco_max": risco_max, "duracao_seg": duracao_real,
            "auditoria_integra": agent.audit.verify()}
