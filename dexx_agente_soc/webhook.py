"""Alerta no celular via webhook configurável por ambiente.

URL e token SÓ por variável de ambiente (DEXX_ALERTA_WEBHOOK_URL /
DEXX_ALERTA_WEBHOOK_TOKEN) — nunca em argumento, relatório ou
auditoria. A URL de webhook costuma conter segredo (Slack/Discord/
ntfy), por isso o retorno/auditoria guardam só o host de destino.

Payload genérico JSON com `text` (Slack) e `content` (Discord) mais o
alerta estruturado; serve para ntfy/Make/Zapier/servidor próprio que
aceite POST JSON. HTTPS obrigatório, exceto localhost (teste/lab).
Falha de envio é declarada com o erro real; nunca finge que avisou.
"""
from __future__ import annotations
import json, os, urllib.error, urllib.request
from urllib.parse import urlsplit

ENV_URL = "DEXX_ALERTA_WEBHOOK_URL"
ENV_TOKEN = "DEXX_ALERTA_WEBHOOK_TOKEN"
ENV_MIN_RISCO = "DEXX_ALERTA_WEBHOOK_MIN_RISCO"


class WebhookBlocked(Exception):
    pass


def _config(env=None) -> tuple[str, str, int]:
    env = os.environ if env is None else env
    url = (env.get(ENV_URL) or "").strip()
    if not url:
        raise WebhookBlocked(
            f"webhook sem URL: defina {ENV_URL} no ambiente "
            "(nunca passe a URL como argumento)")
    partes = urlsplit(url)
    if partes.scheme not in ("https", "http") or not partes.hostname:
        raise WebhookBlocked("URL de webhook inválida no ambiente")
    if partes.username or partes.password:
        raise WebhookBlocked("URL de webhook com credencial embutida "
                             "recusada; use o token por ambiente")
    local = partes.hostname in ("localhost", "127.0.0.1", "::1")
    if partes.scheme != "https" and not local:
        raise WebhookBlocked("webhook fora de localhost exige HTTPS")
    try:
        minimo = int(env.get(ENV_MIN_RISCO) or 70)
    except ValueError:
        raise WebhookBlocked(f"{ENV_MIN_RISCO} deve ser inteiro 0-100")
    if not 0 <= minimo <= 100:
        raise WebhookBlocked(f"{ENV_MIN_RISCO} deve estar entre 0 e 100")
    return url, (env.get(ENV_TOKEN) or "").strip(), minimo


def payload_alerta(finding) -> dict:
    ev = finding.evidence or {}
    sev = ev.get("severidade", "")
    texto = (f"🛡️ DEXX Agente SOC — ALERTA {sev} "
             f"(risco {finding.risk}/100): {finding.title}")
    if finding.reasons:
        texto += f"\n{finding.reasons[0]}"
    if finding.next_steps:
        texto += f"\nAção: {finding.next_steps[0]}"
    return {"text": texto, "content": texto,
            "alerta": {"titulo": finding.title, "risco": finding.risk,
                       "severidade": sev, "ferramenta": finding.tool,
                       "motivos": list(finding.reasons)[:3],
                       "acoes": list(finding.next_steps)[:3],
                       "fonte": ev.get("fonte") or ev.get("alvo")}}


def enviar_alerta_webhook(finding, env=None, opener=None,
                          timeout: float = 5.0,
                          forcar: bool = False) -> dict:
    """Envia 1 alerta. Retorna {enviado, status|erro, destino_host,
    ignorado?} — sem URL completa e sem token, sempre."""
    url, token, minimo = _config(env)
    host = urlsplit(url).hostname
    if not forcar and finding.risk < minimo:
        return {"enviado": False, "ignorado": True,
                "motivo": f"risco {finding.risk} abaixo do mínimo "
                          f"{minimo}", "destino_host": host}
    dados = json.dumps(payload_alerta(finding),
                       ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url, data=dados, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": "dexx-agente-soc"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    abrir = opener or urllib.request.urlopen
    try:
        with abrir(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            resp.read(4096)
    except urllib.error.HTTPError as e:
        return {"enviado": False, "status": e.code,
                "erro": f"HTTP {e.code} do destino do webhook",
                "destino_host": host}
    except Exception as e:  # rede/timeout: declara, não inventa
        return {"enviado": False, "erro": f"{type(e).__name__}: {e}",
                "destino_host": host}
    return {"enviado": 200 <= int(status) < 300, "status": int(status),
            "destino_host": host}
