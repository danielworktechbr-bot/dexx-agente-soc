"""Logs de acesso web/serviço (Apache/Nginx) com alerta explicável.

Parser do formato common/combined (access.log) e dos error.log do
Nginx/Apache. Cada acesso vira evento estruturado (IP, método, página,
status) para aparecer na tela na hora no modo tempo real; a análise
agrupada alerta varredura de páginas sensíveis, 404 em massa, POST
suspeito, status 5xx e erro grave no error.log.

Defensivo apenas: lê log que o operador apontou (onde o agente roda ou
arquivo entregue/coletado com autorização). Não faz requisição, não
testa página, não coleta de terceiro. Caminho/query com segredo é
mascarado na evidência; ausência de alerta não prova ausência de ataque.
"""
from __future__ import annotations
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit
from .tools import Finding

# 203.0.113.7 - daniel [19/Dec/2026:02:10:01 -0300] "GET / HTTP/1.1" 200 1234 "ref" "ua"
_RE_ACCESS = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<usuario>\S+)\s+'
    r'\[(?P<quando>[^\]]+)\]\s+'
    r'"(?P<metodo>[A-Z]+)\s+(?P<caminho>\S+)(?:\s+(?P<protocolo>[^"]*))?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?')
# Nginx: 2026/12/19 02:10:01 [error] 123#0: *45 msg, client: 1.2.3.4, server: x, request: "GET / HTTP/1.1"
_RE_ERRO_NGINX = re.compile(
    r'^(?P<data>\d{4}/\d{2}/\d{2})\s+(?P<hora>\d{2}:\d{2}:\d{2})\s+'
    r'\[(?P<nivel>emerg|alert|crit|error|warn|notice|info|debug)\]\s+'
    r'(?P<msg>.*)$')
# Apache: [Fri Dec 19 02:10:01.123456 2026] [core:error] [pid 123] [client 1.2.3.4:5555] msg
_RE_ERRO_APACHE = re.compile(
    r'^\[(?P<quando>[^\]]+)\]\s+\[(?P<modulo>[\w.-]+):(?P<nivel>\w+)\]\s+'
    r'(?:\[pid \d+(?::tid \d+)?\]\s+)?'
    r'(?:\[client (?P<ip>[^\]:]+)(?::\d+)?\]\s+)?(?P<msg>.*)$')

_SENSIVEIS = (
    ("/.env", "arquivo de ambiente/segredos"), ("/.git", "repositório Git"),
    ("/.aws", "credenciais AWS"), ("/wp-login.php", "login WordPress"),
    ("/wp-admin", "admin WordPress"), ("/xmlrpc.php", "XML-RPC WordPress"),
    ("/phpmyadmin", "phpMyAdmin"), ("/pma", "phpMyAdmin"),
    ("/admin", "área administrativa"), ("/administrator", "admin Joomla"),
    ("config.php", "arquivo de configuração"), ("wp-config", "config WordPress"),
    ("/backup", "backup"), (".sql", "dump SQL"), (".bak", "arquivo backup"),
    ("/shell", "possível shell"), ("webshell", "possível webshell"),
    ("/cgi-bin/", "CGI"), ("/.svn", "repositório SVN"),
    ("/actuator", "Spring Actuator"), ("/server-status", "status do servidor"),
    ("/phpinfo", "phpinfo"), ("/vendor/phpunit", "PHPUnit exposto"),
)
_POST_SUSPEITO = ("/upload", "upload.php", "/wp-admin/admin-ajax.php",
                  "/xmlrpc.php", "/wp-login.php", ".php")
_TRAVERSAL = ("../", "..\\", "%2e%2e", "/etc/passwd", "union select",
              "<script", "or 1=1", "' or '")
_NIVEIS_GRAVES = {"emerg": 85, "alert": 80, "crit": 78, "error": 55}


def _severidade(risco: int) -> str:
    return ("CRÍTICO" if risco >= 85 else "ALTO" if risco >= 70 else
            "ATENÇÃO" if risco >= 40 else "INFO")


def _mascarar_caminho(caminho: str) -> str:
    caminho = re.sub(r"(?i)(password|senha|token|secret|api[_-]?key|"
                     r"authorization)=[^&\s]+", r"\1=[mascarado]", caminho)
    return caminho[:240]


def _parse_quando_access(texto: str):
    try:
        return datetime.strptime(texto, "%d/%b/%Y:%H:%M:%S %z")
    except (ValueError, TypeError):
        return None


def parse_linha_acesso(linha: str, fonte: str = "") -> dict | None:
    """Uma linha de access.log Apache/Nginx -> evento ou None."""
    m = _RE_ACCESS.match(linha.strip())
    if not m:
        return None
    caminho_bruto = m.group("caminho")
    partes = urlsplit(caminho_bruto)
    caminho = unquote(partes.path or caminho_bruto)
    return {
        "tipo": "web_acesso", "fonte": fonte,
        "ts": _parse_quando_access(m.group("quando")),
        "ip": m.group("ip"),
        "usuario": None if m.group("usuario") == "-" else m.group("usuario"),
        "metodo": m.group("metodo"), "caminho": caminho,
        "caminho_mascarado": _mascarar_caminho(caminho_bruto),
        "protocolo": (m.group("protocolo") or "").strip() or None,
        "status": int(m.group("status")),
        "bytes": None if m.group("bytes") == "-" else int(m.group("bytes")),
        "referer": m.group("referer") or None,
        "user_agent": (m.group("ua") or "")[:160] or None,
        "texto": linha.strip()[:240],
    }


def parse_linha_erro_web(linha: str, fonte: str = "") -> dict | None:
    """Uma linha de error.log Nginx/Apache -> evento ou None."""
    texto = linha.strip()
    m = _RE_ERRO_NGINX.match(texto)
    if m:
        msg = m.group("msg")
        ip = re.search(r"client:\s*([0-9a-fA-F.:]+)", msg)
        req = re.search(r'request:\s*"([A-Z]+)\s+(\S+)', msg)
        try:
            ts = datetime.strptime(
                f"{m.group('data')} {m.group('hora')}",
                "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            ts = None
        return {"tipo": "web_erro", "fonte": fonte, "ts": ts,
                "servidor": "nginx", "nivel": m.group("nivel"),
                "ip": ip.group(1) if ip else None,
                "metodo": req.group(1) if req else None,
                "caminho": unquote(urlsplit(req.group(2)).path)
                if req else None,
                "mensagem": msg[:240], "texto": texto[:240]}
    m = _RE_ERRO_APACHE.match(texto)
    if m:
        return {"tipo": "web_erro", "fonte": fonte, "ts": None,
                "servidor": "apache", "nivel": m.group("nivel"),
                "modulo": m.group("modulo"), "ip": m.group("ip"),
                "metodo": None, "caminho": None,
                "mensagem": m.group("msg")[:240], "texto": texto[:240]}
    return None


def parse_linha_web(linha: str, fonte: str = "") -> dict | None:
    return parse_linha_acesso(linha, fonte) or \
        parse_linha_erro_web(linha, fonte)


def formatar_acesso_tempo_real(evento: dict, agora=None) -> str:
    """Linha de tela do acesso: acessou, apareceu."""
    hora = (agora or datetime.now()).strftime("%H:%M:%S")
    if evento.get("tipo") == "web_erro":
        return (f"[{hora}] ⚠️ ERRO WEB {evento.get('servidor', '?')} "
                f"[{evento.get('nivel', '?')}] "
                f"{evento.get('ip') or '-'} "
                f"{evento.get('caminho') or ''} "
                f"{(evento.get('mensagem') or '')[:110]}").rstrip()
    icone = ("🔴" if evento["status"] >= 500 else
             "🟡" if evento["status"] >= 400 else "🌐")
    return (f"[{hora}] {icone} ACESSO {evento['ip']} "
            f"{evento['metodo']} {evento['caminho_mascarado']} "
            f"-> {evento['status']}")


def _sensivel(caminho: str) -> str | None:
    baixo = caminho.lower()
    for padrao, rotulo in _SENSIVEIS:
        if padrao in baixo:
            return rotulo
    return None


def _alerta(titulo, risco, motivos, evidencia, acoes) -> Finding:
    sev = _severidade(risco)
    return Finding("logs", f"[{sev}] {titulo}", risco, motivos,
                   {**evidencia, "severidade": sev, "perfil": "logs-web",
                    "alvo": evidencia.get("fonte", "access.log"),
                    "dry_run": False}, acoes)


def analisar_acessos_web(acessos, erros=(), limite_404: int = 20,
                         limite_sensiveis: int = 3,
                         limite_500: int = 3) -> list[Finding]:
    """Alertas agrupados de acesso web. Limites são do operador."""
    achados: list[Finding] = []
    por_ip_sensivel = defaultdict(list)
    por_ip_404 = defaultdict(list)
    posts_suspeitos = defaultdict(list)
    erros_500 = defaultdict(list)
    for a in acessos:
        rotulo = _sensivel(a["caminho"])
        if rotulo:
            por_ip_sensivel[a["ip"]].append((a, rotulo))
        if a["status"] == 404:
            por_ip_404[a["ip"]].append(a)
        if a["status"] >= 500:
            erros_500[a["ip"]].append(a)
        if a["metodo"] in ("POST", "PUT", "DELETE"):
            baixo = (a["caminho"] + "?" +
                     a["caminho_mascarado"]).lower()
            motivo = None
            if any(t in baixo for t in _TRAVERSAL):
                motivo = "padrão de traversal/injeção no caminho"
            elif rotulo:
                motivo = f"{a['metodo']} em página sensível ({rotulo})"
            elif any(p in baixo for p in _POST_SUSPEITO):
                motivo = f"{a['metodo']} em endpoint executável/upload"
            if motivo:
                posts_suspeitos[a["ip"]].append((a, motivo))

    for ip, itens in sorted(por_ip_sensivel.items(),
                            key=lambda kv: -len(kv[1])):
        distintos = sorted({a["caminho"] for a, _ in itens})
        if len(itens) < limite_sensiveis and len(distintos) < 2:
            # 1-2 toques isolados: atenção baixa, ainda aparece.
            risco = 45
        else:
            risco = 85 if len(distintos) >= 5 else 72
        achados.append(_alerta(
            f"Varredura de páginas sensíveis de {ip}", risco,
            [f"{len(itens)} acesso(s) de {ip} a {len(distintos)} "
             f"caminho(s) sensível(is): {', '.join(distintos[:6])}. "
             "Padrão de reconhecimento automatizado procurando "
             "segredo/admin exposto."],
            {"fonte": itens[0][0]["fonte"], "ip": ip,
             "total": len(itens), "caminhos": distintos[:20],
             "rotulos": sorted({r for _, r in itens}),
             "exemplos": [formatar_acesso_tempo_real(a) for a, _ in itens[:3]]},
            [f"Bloquear/rate-limit {ip} e confirmar que nenhum caminho "
             "sensível responde 200.",
             "Remover segredo/backup da raiz web e proteger /admin."]))
    for ip, itens in sorted(por_ip_404.items(), key=lambda kv: -len(kv[1])):
        if len(itens) < limite_404:
            continue
        distintos = sorted({a["caminho"] for a in itens})
        achados.append(_alerta(
            f"404 em massa de {ip} ({len(itens)}x)", 78 if len(itens) >= 100 else 62,
            [f"{len(itens)} respostas 404 para {ip} em "
             f"{len(distintos)} caminho(s) distinto(s) — varredura de "
             "diretórios/arquivos (fuzzing), não navegação normal."],
            {"fonte": itens[0]["fonte"], "ip": ip, "total": len(itens),
             "caminhos": distintos[:20],
             "exemplos": [formatar_acesso_tempo_real(a) for a in itens[:3]]},
            [f"Rate-limit/bloquear {ip} no WAF/servidor e revisar se "
             "algum caminho varrido existe de verdade."]))
    for ip, itens in sorted(posts_suspeitos.items(),
                            key=lambda kv: -len(kv[1])):
        sucesso = [a for a, _ in itens if a["status"] < 400]
        risco = 88 if sucesso and len(itens) >= 3 else 70 if sucesso else 58
        achados.append(_alerta(
            f"POST suspeito de {ip} ({len(itens)}x)", risco,
            [f"{len(itens)} envio(s) suspeito(s) de {ip}: "
             + "; ".join(sorted({m for _, m in itens})[:3])
             + (f". {len(sucesso)} retornou sucesso (<400) — confirmar "
                "o que foi aceito." if sucesso else
                ". Nenhum retornou sucesso no trecho lido.")],
            {"fonte": itens[0][0]["fonte"], "ip": ip,
             "total": len(itens), "com_sucesso": len(sucesso),
             "caminhos": sorted({a["caminho"] for a, _ in itens})[:20],
             "exemplos": [formatar_acesso_tempo_real(a) for a, _ in itens[:3]]},
            ["Auditar o endpoint alvo e o que foi gravado/executado; "
             "se upload, caçar arquivo novo na raiz web.",
             f"Bloquear {ip} se não for integração conhecida."]))
    total_500 = sum(len(v) for v in erros_500.values())
    if total_500 >= limite_500:
        status = Counter(a["status"] for v in erros_500.values() for a in v)
        caminhos = Counter(a["caminho"] for v in erros_500.values()
                           for a in v)
        achados.append(_alerta(
            f"Status 5xx no acesso web ({total_500}x)",
            75 if total_500 >= 20 else 55,
            [f"{total_500} resposta(s) de erro do servidor "
             f"({dict(status)}), caminhos mais atingidos: "
             + ", ".join(f"{c} ({n}x)" for c, n in caminhos.most_common(5))
             + ". Pode ser falha da aplicação, backend fora ou "
             "exploração derrubando serviço."],
            {"fonte": next(iter(erros_500.values()))[0]["fonte"],
             "total": total_500, "status": dict(status),
             "caminhos": [c for c, _ in caminhos.most_common(20)]},
            ["Cruzar com o error.log no mesmo horário e corrigir a "
             "causa; 5xx repetido em caminho sensível = investigar."]))
    graves = [e for e in erros if e.get("nivel") in _NIVEIS_GRAVES]
    if graves:
        pior = max(graves, key=lambda e: _NIVEIS_GRAVES[e["nivel"]])
        risco = _NIVEIS_GRAVES[pior["nivel"]]
        if len(graves) >= 10:
            risco = max(risco, 72)
        achados.append(_alerta(
            f"Erro grave no error.log web ({len(graves)}x)", risco,
            [f"{len(graves)} erro(s) [{pior['nivel']}] ou acima no "
             f"{pior.get('servidor', 'servidor web')}. Exemplo: "
             f"{(pior.get('mensagem') or '')[:160]}"],
            {"fonte": pior["fonte"], "total": len(graves),
             "nivel_pior": pior["nivel"],
             "exemplos": [formatar_acesso_tempo_real(e) for e in graves[:3]]},
            ["Ler o error.log completo no horário e corrigir a causa "
             "(permissão, upstream, certificado, disco)."]))
    return sorted(achados, key=lambda f: -f.risk)
