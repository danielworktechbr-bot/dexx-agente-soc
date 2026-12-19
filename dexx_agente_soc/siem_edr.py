"""Ingestão de alertas SIEM/EDR exportados, com detecção explicável pt-BR.

Lê arquivo/pasta LOCAL apontado pelo operador: export JSON/JSONL
genérico, JSON estilo Wazuh, CEF, syslog-ish e texto exportado do
Windows Defender/Sysmon (wevtutil/Visualizador de Eventos em texto).
Normaliza tempo/host/usuário/severidade/regra/fonte, declara campo
ausente (nunca inventa) e detecta: malware/ransomware, dump de
credencial (LSASS/Mimikatz), persistência (run key, tarefa agendada,
serviço novo), PowerShell codificado/suspeito, LOLBin, novo admin,
adulteração/desligamento do EDR, alerta de severidade alta e repetição
de alertas no mesmo host/usuário. Segredo mascarado na evidência,
tetos de leitura declarados, auditoria hash-chain com SHA-256 das
fontes — nunca o conteúdo inteiro.

Governança igual ao comando `logs`: referência de autorização do dono
dos alertas + aprovador humano são obrigatórios e entram na auditoria.

Limites honestos: isto é INGESTÃO de export/arquivo que o operador
entrega (ou que uma API do SIEM/EDR salvou em arquivo). Não substitui
o produto SIEM/EDR, não instala agente, não coleta endpoint sozinho,
não bloqueia processo nem isola máquina. Ausência de alerta no export
não prova ausência de ataque (export pode estar filtrado/atrasado).
"""
from __future__ import annotations
import gzip, hashlib, json, re
from collections import Counter, defaultdict
from pathlib import Path
from .tools import Finding

MAX_ARQUIVOS = 20
MAX_LINHAS_POR_ARQUIVO = 200_000
MAX_BYTES_POR_ARQUIVO = 32 * 1024 * 1024
MAX_ACHADOS = 50
_EXT = {".json", ".jsonl", ".ndjson", ".cef", ".log", ".txt", ".gz", ""}
_NOME_UTIL = re.compile(r"(siem|edr|wazuh|defender|sysmon|alert|cef|"
                        r"security)", re.I)


class SiemEdrBlocked(Exception):
    """Fonte ausente/ilegível ou sem governança — nada é inventado."""


def _mascarar(texto: str) -> str:
    texto = re.sub(r"(?i)(password|senha|passwd|pwd|token|secret|api[_-]?key|"
                   r"authorization|credential)"
                   r"(\s*[:=]\s*)([^\s\"',;]+)",
                   r"\1\2[mascarado]", str(texto))
    texto = re.sub(r"(?i)(--?(?:password|senha|passwd|pwd|token|secret))"
                   r"(\s+)([^\s\"',;]+)", r"\1\2[mascarado]", texto)
    texto = re.sub(r"(?i)(bearer)\s+\S+", r"\1 [mascarado]", texto)
    texto = re.sub(r"(?i)([?&](?:token|key|password|secret)=)[^&\s]+",
                   r"\1[mascarado]", texto)
    return texto.strip()[:240]


def _severidade(risco: int) -> str:
    return ("CRÍTICO" if risco >= 85 else "ALTO" if risco >= 70 else
            "ATENÇÃO" if risco >= 40 else "INFO")


# --- leitura de fontes (mesmos tetos declarados do comando logs) --------
def _arquivos_de(caminhos) -> tuple[list[Path], list[str]]:
    arquivos, ignorados = [], []
    for bruto in caminhos:
        p = Path(bruto).expanduser()
        if not p.exists():
            raise SiemEdrBlocked(f"export SIEM/EDR não encontrado: {p}")
        if p.is_dir():
            filhos = sorted(f for f in p.iterdir() if f.is_file())
            uteis = [f for f in filhos
                     if f.suffix.lower() in _EXT or _NOME_UTIL.search(f.name)]
            ignorados += [str(f) for f in filhos if f not in uteis]
            arquivos += uteis
        else:
            arquivos.append(p)
    if len(arquivos) > MAX_ARQUIVOS:
        ignorados += [str(f) for f in arquivos[MAX_ARQUIVOS:]]
        arquivos = arquivos[:MAX_ARQUIVOS]
    if not arquivos:
        raise SiemEdrBlocked("nenhum arquivo de export utilizável nos "
                             "caminhos apontados")
    return arquivos, ignorados


def _ler_texto(p: Path) -> tuple[str, dict]:
    try:
        if p.suffix.lower() == ".gz":
            with gzip.open(p, "rb") as f:
                bruto = f.read(MAX_BYTES_POR_ARQUIVO + 1)
        else:
            with open(p, "rb") as f:
                bruto = f.read(MAX_BYTES_POR_ARQUIVO + 1)
    except OSError as e:
        raise SiemEdrBlocked(f"não li o export {p}: {e}")
    truncado_bytes = len(bruto) > MAX_BYTES_POR_ARQUIVO
    bruto = bruto[:MAX_BYTES_POR_ARQUIVO]
    texto = bruto.decode("utf-8", errors="replace")
    linhas = texto.splitlines()
    truncado_linhas = len(linhas) > MAX_LINHAS_POR_ARQUIVO
    if truncado_linhas:
        linhas = linhas[-MAX_LINHAS_POR_ARQUIVO:]
        texto = "\n".join(linhas)
    meta = {"arquivo": str(p),
            "sha256": hashlib.sha256(bruto).hexdigest(),
            "linhas_lidas": len(linhas),
            "truncado": bool(truncado_bytes or truncado_linhas)}
    return texto, meta


# --- normalização ---------------------------------------------------------
def _achatar(obj, prefixo: str = "") -> dict:
    """Dict aninhado -> {chave.pontuada.minuscula: valor escalar}."""
    plano = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            chave = f"{prefixo}.{k}".lower() if prefixo else str(k).lower()
            if isinstance(v, (dict, list)):
                plano.update(_achatar(v, chave))
            elif v not in (None, ""):
                plano[chave] = v
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:20]):
            plano.update(_achatar(v, f"{prefixo}.{i}"))
    return plano


def _primeiro(plano: dict, *chaves):
    for c in chaves:
        if plano.get(c) not in (None, ""):
            return plano[c]
    # sufixo: data.win.eventdata.targetusername casa targetusername
    for c in chaves:
        for k, v in plano.items():
            if k.endswith("." + c) and v not in (None, ""):
                return v
    return None


_SEV_TEXTO = {"critical": 95, "critico": 95, "crítico": 95, "fatal": 95,
              "high": 80, "alto": 80, "alta": 80, "severe": 85,
              "medium": 55, "medio": 55, "médio": 55, "media": 55,
              "média": 55, "warning": 45, "warn": 45, "low": 25,
              "baixo": 25, "baixa": 25, "info": 10, "informational": 10,
              "notice": 15, "debug": 5}


def _severidade_score(valor, escala: str | None = None):
    """Severidade do export -> 0-100, ou None se ausente/ilegível.

    Escalas declaradas: Wazuh rule.level 0-15; CEF 0-10; syslog 0-7
    (0=emergência). Número genérico: 0-10 vira x10, 11-100 é direto.
    """
    if valor in (None, ""):
        return None
    if isinstance(valor, str):
        texto = valor.strip().lower()
        if texto in _SEV_TEXTO:
            return _SEV_TEXTO[texto]
        try:
            valor = float(texto)
        except ValueError:
            return None
    if not isinstance(valor, (int, float)) or isinstance(valor, bool):
        return None
    v = float(valor)
    if escala == "wazuh":            # 0-15
        return max(0, min(100, round(v / 15 * 100)))
    if escala == "cef":              # 0-10
        return max(0, min(100, round(v * 10)))
    if escala == "syslog":           # 0 emerg .. 7 debug
        return {0: 100, 1: 95, 2: 90, 3: 80, 4: 55, 5: 35,
                6: 15, 7: 5}.get(int(v))
    if 0 <= v <= 10:
        return round(v * 10)
    return max(0, min(100, round(v)))


def _evento(fonte_arquivo, formato, ts=None, host=None, user=None,
            severidade=None, regra=None, fonte=None, texto="",
            campos=None) -> dict:
    return {"ts": str(ts) if ts not in (None, "") else None,
            "host": str(host) if host not in (None, "") else None,
            "user": str(user) if user not in (None, "") else None,
            "severidade_score": severidade,
            "severidade": (_severidade(severidade)
                           if severidade is not None else None),
            "regra": (_mascarar(str(regra)) if regra not in (None, "")
                      else None),
            "fonte": str(fonte) if fonte not in (None, "") else formato,
            "formato": formato, "arquivo": fonte_arquivo,
            "texto": _mascarar(texto or regra or ""),
            "campos": campos or {}}


def _evento_de_json(obj: dict, arquivo: str) -> dict:
    plano = _achatar(obj)
    wazuh = any(k.startswith(("rule.", "agent.", "decoder."))
                for k in plano) and ("rule.level" in plano
                                     or "agent.name" in plano)
    formato = "wazuh-json" if wazuh else "json"
    sev_bruta = _primeiro(plano, "rule.level" if wazuh else "severity",
                          "severity", "level", "priority", "risk_score",
                          "score")
    escala = "wazuh" if wazuh and "rule.level" in plano else None
    regra = _primeiro(plano, "rule.description", "rule.name", "rule",
                      "title", "name", "signature", "event_name",
                      "alert_name", "threatname", "threat_name",
                      "message", "msg", "full_log", "description")
    texto_busca = " ".join(str(v) for v in plano.values()
                           if not isinstance(v, bool))[:4000]
    return _evento(
        arquivo, formato,
        ts=_primeiro(plano, "timestamp", "@timestamp", "time", "date",
                     "event_time", "created_at", "datetime"),
        host=_primeiro(plano, "agent.name", "host", "hostname",
                       "computer", "computername", "device", "device_name",
                       "machine", "endpoint", "src_host", "dhost"),
        user=_primeiro(plano, "targetusername", "srcuser", "user",
                       "username", "account", "account_name", "usuario",
                       "subjectusername", "suser", "duser"),
        severidade=_severidade_score(sev_bruta, escala),
        regra=regra,
        fonte=_primeiro(plano, "decoder.name", "source", "product",
                        "vendor", "provider", "location", "sensor"),
        texto=texto_busca,
        campos={"regra_id": _primeiro(plano, "rule.id", "rule_id",
                                      "signature_id", "event_id",
                                      "eventid")})


_RE_CEF = re.compile(r"CEF:\d+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|"
                     r"([^|]*)\|([^|]*)\|(.*)$")
_RE_CEF_EXT = re.compile(r"(\w+)=((?:\\.|[^ ])+?)(?=\s+\w+=|\s*$)")


def _evento_cef(linha: str, arquivo: str):
    m = _RE_CEF.search(linha)
    if not m:
        return None
    vendor, produto, _versao, sig_id, nome, sev, ext = m.groups()
    campos = {k.lower(): v.replace("\\=", "=").replace("\\|", "|")
              for k, v in _RE_CEF_EXT.findall(ext)}
    return _evento(
        arquivo, "cef",
        ts=campos.get("rt") or campos.get("start") or campos.get("end"),
        host=campos.get("dhost") or campos.get("shost") or campos.get("dvchost"),
        user=campos.get("duser") or campos.get("suser"),
        severidade=_severidade_score(sev, "cef"),
        regra=nome or sig_id,
        fonte=f"{vendor} {produto}".strip() or "CEF",
        texto=linha, campos={"regra_id": sig_id,
                             "src": campos.get("src"),
                             "dst": campos.get("dst")})


_RE_SYSLOG_PRI = re.compile(r"^<(\d{1,3})>")
_RE_SYSLOG = re.compile(
    r"^(?:<\d{1,3}>)?(?:(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)|"
    r"([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+(\S+)\s+"
    r"([\w./-]+)(?:\[\d+\])?:\s*(.*)$")
_RE_KV = re.compile(r"(\w[\w.-]*)=([^\s,;]+)")


def _evento_syslog(linha: str, arquivo: str) -> dict:
    pri = _RE_SYSLOG_PRI.match(linha)
    sev = _severidade_score(int(pri.group(1)) % 8, "syslog") if pri else None
    m = _RE_SYSLOG.match(linha)
    kv = {k.lower(): v.strip("\"'") for k, v in _RE_KV.findall(linha)}
    if m:
        ts = m.group(1) or m.group(2)
        host, processo, mensagem = m.group(3), m.group(4), m.group(5)
    else:
        ts, host, processo, mensagem = None, kv.get("host"), None, linha
    if sev is None:
        sev = _severidade_score(kv.get("severity") or kv.get("level"))
    return _evento(
        arquivo, "syslog", ts=ts,
        host=host or kv.get("hostname") or kv.get("computer"),
        user=kv.get("user") or kv.get("username") or kv.get("srcuser"),
        severidade=sev,
        regra=kv.get("rule") or kv.get("signature") or mensagem,
        fonte=processo or kv.get("source") or "syslog",
        texto=linha)


# Texto exportado Windows Defender/Sysmon (blocos Event ID: ... ou linha)
_CAMPOS_WIN = {
    "computer": "host", "account name": "user", "user": "user",
    "target account name": "user_alvo", "image": "image",
    "commandline": "commandline", "command line": "commandline",
    "parentimage": "parentimage", "targetobject": "targetobject",
    "details": "details", "threat name": "threat", "threatname": "threat",
    "severity": "severity", "date": "ts", "source": "source",
    "category": "category", "action": "action", "process": "process",
    "service name": "service", "task name": "task",
    "group name": "group", "member name": "member",
}
_RE_EVENT_ID = re.compile(r"Event ID:\s*(\d+)")


def _eventos_windows_texto(linhas: list[str], arquivo: str):
    eventos, bloco = [], None

    def fechar():
        if bloco and bloco.get("event_id"):
            texto = " ".join(f"{k}={v}" for k, v in bloco.items())
            fonte = ("sysmon" if "sysmon" in texto.lower() else
                     "windows-defender" if "defender" in texto.lower()
                     else "windows-evento")
            eventos.append(_evento(
                arquivo, fonte, ts=bloco.get("ts"), host=bloco.get("host"),
                user=bloco.get("user") or bloco.get("user_alvo"),
                severidade=_severidade_score(bloco.get("severity")),
                regra=(bloco.get("threat") or bloco.get("category")
                       or f"Evento Windows {bloco['event_id']}"),
                fonte=bloco.get("source") or fonte, texto=texto,
                campos={"regra_id": bloco["event_id"]}))

    for linha in linhas:
        m = _RE_EVENT_ID.search(linha)
        if m:
            fechar()
            bloco = {"event_id": m.group(1)}
            continue
        if bloco is not None:
            m_campo = re.match(r"\s*([A-Za-z][A-Za-z ]{1,30}):\s*(.+)$",
                               linha)
            if m_campo and m_campo.group(1).strip().lower() in _CAMPOS_WIN:
                chave = _CAMPOS_WIN[m_campo.group(1).strip().lower()]
                valor = m_campo.group(2).strip()
                if valor not in ("-", ""):
                    bloco.setdefault(chave, valor)
                continue
            if re.match(r"^(Event\[\d+\]|Log Name:|Keywords:|Task Category:)",
                        linha):
                if "defender" in linha.lower():
                    bloco.setdefault("source", "Microsoft-Windows-"
                                     "Windows Defender")
                if "sysmon" in linha.lower():
                    bloco.setdefault("source", "Microsoft-Windows-Sysmon")
                continue
    fechar()
    return eventos


def _parse_arquivo(texto: str, arquivo: str):
    """Retorna (eventos, linhas_ignoradas). Formato detectado por linha/
    bloco; JSON de arquivo inteiro (array/objeto) tem prioridade."""
    limpo = texto.strip()
    if limpo.startswith(("[", "{")):
        try:
            dados = json.loads(limpo)
        except ValueError:
            dados = None
        if isinstance(dados, dict):
            lista = next((v for v in dados.values()
                          if isinstance(v, list) and v
                          and isinstance(v[0], dict)), None)
            dados = lista if lista is not None else [dados]
        if isinstance(dados, list):
            eventos = [_evento_de_json(o, arquivo) for o in dados
                       if isinstance(o, dict)]
            return eventos, len(dados) - len(eventos)
    linhas = texto.splitlines()
    eventos, ignoradas, resto = [], 0, []
    for linha in linhas:
        if not linha.strip():
            continue
        if linha.lstrip().startswith("{"):
            try:
                obj = json.loads(linha)
            except ValueError:
                ignoradas += 1
                continue
            if isinstance(obj, dict):
                eventos.append(_evento_de_json(obj, arquivo))
            else:
                ignoradas += 1
            continue
        cef = _evento_cef(linha, arquivo)
        if cef:
            eventos.append(cef)
            continue
        resto.append(linha)
    # Blocos Windows (Defender/Sysmon) consomem suas linhas; o que sobra
    # e não é bloco vira syslog-ish linha a linha.
    win = _eventos_windows_texto(resto, arquivo)
    if win:
        eventos += win
        consumidas = {l for l in resto
                      if _RE_EVENT_ID.search(l)
                      or re.match(r"\s*[A-Za-z][A-Za-z ]{1,30}:\s", l)
                      or re.match(r"^(Event\[\d+\]|Log Name:|Keywords:|"
                                  r"Task Category:)", l)}
        resto = [l for l in resto if l not in consumidas]
    eventos += [_evento_syslog(l, arquivo) for l in resto if l.strip()]
    return eventos, ignoradas


# --- detecções --------------------------------------------------------------
# (categoria, risco, regex, título, motivo, ação)
_NEGACAO = re.compile(r"(?i)\b(no threats?|nenhuma ameaça|sem ameaças?|"
                      r"clean|limpo|not (?:found|detected)|"
                      r"não (?:foi )?(?:detectad|encontrad))")
_DETECCOES = [
    ("ransomware", 92,
     re.compile(r"(?i)\bransomware\b|ransom note|nota de resgate|"
                r"arquivos? (?:criptografados|sequestrados)|"
                r"files? encrypted by"),
     "Indicador de ransomware",
     "O alerta menciona ransomware/criptografia de arquivos — tratar "
     "como incidente até provar o contrário.",
     "Isolar o host da rede AGORA, preservar evidência e acionar o "
     "plano de resposta; não pagar resgate sem decisão da direção."),
    ("malware", 85,
     re.compile(r"(?i)\b(malware|trojan|backdoor|rootkit|keylogger|"
                r"stealer|infostealer|virus|vírus)\b|"
                r"threat (?:detected|found)|ameaça detectada|"
                r"malicious (?:file|process|code)|arquivo malicioso"),
     "Indicador de malware",
     "O SIEM/EDR registrou malware/ameaça neste host/usuário.",
     "Confirmar quarentena/remoção no EDR, caçar o mesmo hash/processo "
     "nos outros hosts e trocar credenciais usadas na máquina."),
    ("credencial-lsass", 95,
     re.compile(r"(?i)mimikatz|sekurlsa|lsass.{0,60}(dump|access|acesso|"
                r"read|leitura)|procdump.{0,40}lsass|comsvcs.{0,40}minidump|"
                r"credential dumping|dump de credencia"),
     "Dump de credencial (LSASS)",
     "Sinal de roubo de credencial da memória (LSASS/Mimikatz) — "
     "senha/hash de quem logou na máquina pode ter vazado.",
     "Isolar o host, trocar senhas de todas as contas que logaram nele "
     "e revogar sessões/tokens."),
    ("persistencia", 80,
     re.compile(r"(?i)currentversion\\run|runonce|\\run key|"
                r"schtasks.{0,30}/create|scheduled task (?:created|registered)|"
                r"tarefa agendada (?:criada|registrada)|"
                r"service (?:installed|created)|serviço (?:instalado|criado)|"
                r"startup folder|pasta de inicializa|"
                r"wmi.{0,30}(subscription|persistence)|"
                r"event ?id[:= ]*(?:7045|4698)\b"),
     "Persistência (run key/tarefa/serviço)",
     "Mecanismo de persistência registrado: programa volta a rodar "
     "sozinho após reboot/logon.",
     "Confrontar com instalação/manutenção conhecida; desconhecido = "
     "remover a persistência e caçar o binário que ela aponta."),
    ("powershell-codificado", 85,
     re.compile(r"(?i)powershell.{0,120}(-e(?:nc|ncodedcommand)?\s|"
                r"-encodedcommand|frombase64string)|"
                r"-encodedcommand\b|invoke-expression|\biex\s*\(|"
                r"downloadstring|downloadfile.{0,40}http"),
     "PowerShell codificado/suspeito",
     "PowerShell com comando codificado ou download+execução — padrão "
     "clássico de loader de malware.",
     "Decodificar o comando em laboratório, identificar o processo pai "
     "e o destino de rede; bloquear o hash/URL no perímetro."),
    ("powershell-suspeito", 72,
     re.compile(r"(?i)powershell.{0,120}(-w(?:indowstyle)?\s+hidden|"
                r"-ep\s+bypass|-executionpolicy\s+bypass|-nop\b|"
                r"-noprofile)"),
     "PowerShell oculto/bypass",
     "PowerShell escondendo janela ou furando a política de execução.",
     "Identificar quem/o que chamou o PowerShell e se há script "
     "assinado/conhecido por trás."),
    ("lolbin", 80,
     re.compile(r"(?i)certutil.{0,60}(-urlcache|-decode)|"
                r"mshta.{0,60}https?://|regsvr32.{0,60}/i:https?|"
                r"rundll32.{0,60}(javascript:|comsvcs)|"
                r"bitsadmin.{0,40}/transfer|wmic.{0,40}process call create|"
                r"\b(msbuild|installutil|forfiles|pcalua)\.exe\b.{0,60}https?://"),
     "LOLBin abusado (binário legítimo)",
     "Binário legítimo do Windows usado para baixar/executar código — "
     "técnica para fugir de antivírus.",
     "Bloquear a URL/hash, revisar o processo pai e avaliar regra de "
     "AppLocker/WDAC para o binário."),
    ("novo-admin", 88,
     re.compile(r"(?i)added to.{0,40}(administrators|admins)|"
                r"adicionado.{0,40}(administradores|grupo admin)|"
                r"net localgroup administrators.{0,30}/add|"
                r"event ?id[:= ]*(?:4728|4732|4756)\b|"
                r"member added to.{0,40}security group"),
     "Novo administrador / grupo privilegiado",
     "Conta entrou em grupo privilegiado — escalação de privilégio ou "
     "persistência com poder total.",
     "Confirmar quem adicionou e por quê AGORA; sem justificativa, "
     "remover do grupo e trocar a senha da conta."),
    ("edr-adulterado", 90,
     re.compile(r"(?i)tamper protection.{0,30}(disabled|desativad)|"
                r"(defender|antivirus|antivírus|edr|real-?time protection|"
                r"proteção em tempo real).{0,40}(disabled|desativad|"
                r"stopped|parad|turned off|desligad)|"
                r"(windefend|sense|securityhealthservice).{0,40}"
                r"(stopped|disabled|parad)|"
                r"exclusion (?:added|path)|exclusão adicionada|"
                r"set-mppreference.{0,60}disable"),
     "EDR/antivírus adulterado ou desligado",
     "Proteção do endpoint foi desligada/excluída — passo comum antes "
     "de ransomware e roubo de dados.",
     "Religar a proteção, descobrir quem desligou e varrer o host "
     "inteiro; tratar o período sem proteção como suspeito."),
]


def _alerta(categoria, titulo, risco, motivos, evidencia, acoes) -> Finding:
    sev = _severidade(risco)
    return Finding("siem_edr", f"[{sev}] {titulo}", risco, motivos,
                   {**evidencia, "severidade": sev, "perfil": "siem-edr",
                    "categoria": categoria, "dry_run": False}, acoes)


def analisar_eventos_siem_edr(eventos, limite_repetidos: int = 5
                              ) -> list[Finding]:
    if limite_repetidos < 2:
        raise SiemEdrBlocked("limite de repetidos deve ser >= 2")
    grupos: dict[tuple, dict] = {}
    contagem_host_user: Counter = Counter()
    max_sev_host_user: dict[tuple, int] = {}

    def registrar(categoria, titulo, risco, motivo, acao, e):
        host = e["host"] or "host não informado"
        user = e["user"] or "usuário não informado"
        chave = (categoria, host, user, e["regra"] or "")
        g = grupos.setdefault(chave, {
            "categoria": categoria, "titulo": titulo, "risco": risco,
            "motivo": motivo, "acao": acao, "host": e["host"],
            "user": e["user"], "regra": e["regra"], "fonte": e["fonte"],
            "formato": e["formato"], "arquivo": e["arquivo"],
            "total": 0, "exemplos": [], "primeiro_ts": e["ts"],
            "ultimo_ts": e["ts"]})
        g["total"] += 1
        g["risco"] = max(g["risco"], risco)
        if e["ts"]:
            g["primeiro_ts"] = g["primeiro_ts"] or e["ts"]
            g["ultimo_ts"] = e["ts"]
        if len(g["exemplos"]) < 3:
            g["exemplos"].append(e["texto"])

    for e in eventos:
        texto = f"{e['regra'] or ''} {e['texto']}"
        casou = False
        categorias_casadas = set()
        for categoria, risco, regex, titulo, motivo, acao in _DETECCOES:
            if categoria == "powershell-suspeito" \
                    and "powershell-codificado" in categorias_casadas:
                continue    # codificado já cobre o mesmo evento
            if not regex.search(texto):
                continue
            if categoria in ("malware", "ransomware") \
                    and _NEGACAO.search(texto):
                continue    # "scan limpo, nenhuma ameaça" não é alerta
            registrar(categoria, titulo, risco, motivo, acao, e)
            casou = True
            categorias_casadas.add(categoria)
        sev = e["severidade_score"]
        if not casou and sev is not None and sev >= 70:
            registrar("severidade-alta", "Alerta de severidade alta do "
                      "SIEM/EDR", max(70, sev),
                      f"O export classificou este alerta com severidade "
                      f"{sev}/100 ({e['severidade']}) e nenhuma regra "
                      "específica do agente casou — vale triagem humana.",
                      "Triar no console do SIEM/EDR: confirmar se é "
                      "verdadeiro positivo e qual foi a contenção.", e)
            casou = True
        if casou or (sev is not None and sev >= 40):
            chave_hu = (e["host"] or "host não informado",
                        e["user"] or "usuário não informado")
            contagem_host_user[chave_hu] += 1
            if sev is not None:
                max_sev_host_user[chave_hu] = max(
                    max_sev_host_user.get(chave_hu, 0), sev)

    achados = []
    for g in grupos.values():
        host = g["host"] or "host não informado"
        user = g["user"] or "usuário não informado"
        achados.append(_alerta(
            g["categoria"],
            f"{g['titulo']} em {host} ({user})"
            + (f" ×{g['total']}" if g["total"] > 1 else ""),
            g["risco"],
            [g["motivo"],
             f"Regra do export: {g['regra'] or 'não informada'} · "
             f"fonte: {g['fonte']} ({g['formato']}) · "
             f"{g['total']} evento(s)."],
            {"alvo": host, "host": g["host"], "usuario": g["user"],
             "regra": g["regra"], "fonte": g["fonte"],
             "formato": g["formato"], "arquivo": g["arquivo"],
             "total": g["total"], "primeiro_ts": g["primeiro_ts"],
             "ultimo_ts": g["ultimo_ts"], "exemplos": g["exemplos"]},
            [g["acao"]]))

    for (host, user), total in contagem_host_user.items():
        if total < limite_repetidos:
            continue
        sev_max = max_sev_host_user.get((host, user), 0)
        risco = 90 if total >= 20 or sev_max >= 90 else \
            80 if total >= 10 or sev_max >= 70 else 70
        achados.append(_alerta(
            "repeticao-host-usuario",
            f"Alertas repetidos em {host} ({user}): {total} evento(s)",
            risco,
            [f"{total} alerta(s) relevantes (severidade ≥40 ou regra do "
             f"agente) no mesmo host/usuário; severidade máxima do "
             f"export: {sev_max}/100. Repetição assim é campanha, "
             "infecção ativa ou regra ruidosa — os três pedem decisão."],
            {"alvo": host, "host": None if host.startswith("host não")
             else host,
             "usuario": None if user.startswith("usuário não") else user,
             "total": total, "severidade_max_export": sev_max},
            ["Abrir o host no console do SIEM/EDR e olhar a linha do "
             "tempo completa; se for ruído, ajustar a regra com registro."]))

    achados.sort(key=lambda f: (-f.risk, f.title))
    return achados[:MAX_ACHADOS]


def findings_siem_edr(agent, caminhos, autorizacao_ref: str = "",
                      aprovador: str = "",
                      limite_repetidos: int = 5) -> list[Finding]:
    """Ingere exports SIEM/EDR locais apontados pelo operador.

    Governança obrigatória (igual a `logs`): autorização + aprovador.
    Auditoria registra fontes (SHA-256), formatos, contagens e campos
    ausentes — nunca o conteúdo inteiro nem segredo sem máscara.
    """
    if not str(autorizacao_ref).strip():
        raise SiemEdrBlocked("sem referência de autorização do dono dos "
                             "alertas — ingestão SIEM/EDR é governada")
    if not str(aprovador).strip():
        raise SiemEdrBlocked("sem aprovador humano registrado — "
                             "ingestão SIEM/EDR é governada")
    arquivos, ignorados = _arquivos_de(caminhos)
    eventos, fontes, ignoradas_total = [], [], 0
    for p in arquivos:
        texto, meta = _ler_texto(p)
        evs, ignoradas = _parse_arquivo(texto, str(p))
        meta["eventos"] = len(evs)
        meta["linhas_ignoradas"] = ignoradas
        fontes.append(meta)
        eventos += evs
        ignoradas_total += ignoradas
    achados = analisar_eventos_siem_edr(eventos, limite_repetidos)
    formatos = dict(Counter(e["formato"] for e in eventos))
    ausentes = {campo: sum(1 for e in eventos if e[campo] is None)
                for campo in ("ts", "host", "user", "severidade_score",
                              "regra")}
    risco_max = max((f.risk for f in achados), default=0)
    agent.audit.append("siem_edr_varredura", {
        "fontes": fontes, "ignorados": ignorados[:20],
        "eventos": len(eventos), "formatos": formatos,
        "campos_ausentes": ausentes,
        "linhas_ignoradas": ignoradas_total,
        "alertas": len(achados), "risco_max": risco_max,
        "autorizacao_ref": autorizacao_ref, "aprovador": aprovador,
        "limite_repetidos": limite_repetidos})
    motivos = [
        f"Fontes lidas: {', '.join(f['arquivo'] for f in fontes)}.",
        "Formatos reconhecidos: "
        + (", ".join(f"{k}={v}" for k, v in sorted(formatos.items()))
           or "nenhum evento")
        + ".",
        "Ingestão de export/arquivo entregue pelo operador — não "
        "substitui o SIEM/EDR, não é agente no endpoint e não contém "
        "máquina sozinho. Ausência de alerta no export não prova "
        "ausência de ataque (export filtrado/atrasado)."]
    for campo, rotulo in (("ts", "tempo"), ("host", "host"),
                          ("user", "usuário"),
                          ("severidade_score", "severidade"),
                          ("regra", "regra")):
        if ausentes[campo]:
            motivos.append(f"Campo ausente declarado: {ausentes[campo]} "
                           f"evento(s) sem {rotulo} no export (não "
                           "inventado).")
    if ignoradas_total:
        motivos.append(f"{ignoradas_total} linha(s) ignorada(s) "
                       "(JSON inválido/não-objeto) — contadas, não "
                       "interpretadas.")
    if ignorados:
        motivos.append(f"{len(ignorados)} arquivo(s) ignorado(s) na "
                       f"pasta/limite de {MAX_ARQUIVOS}.")
    motivos += [f"Fonte truncada no limite de leitura: {f['arquivo']} "
                "(ficou o trecho mais recente)."
                for f in fontes if f["truncado"]]
    resumo = Finding(
        "siem_edr",
        f"Ingestão SIEM/EDR — {len(achados)} alerta(s) em "
        f"{len(eventos)} evento(s)",
        risco_max, motivos,
        {"perfil": "siem-edr", "alvo": fontes[0]["arquivo"],
         "fontes": fontes, "eventos": len(eventos), "formatos": formatos,
         "campos_ausentes": ausentes, "total_alertas": len(achados),
         "dry_run": False},
        ["Tratar alertas ALTO/CRÍTICO primeiro no console do SIEM/EDR; "
         "repetir na rodada autônoma para antes/depois."])
    return [resumo] + achados
