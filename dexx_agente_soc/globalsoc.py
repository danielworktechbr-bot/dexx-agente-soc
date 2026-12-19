"""Integração GlobalSOC por arquivo local (export JSON/CSV).

Sem inventar dado: lê o que o arquivo traz, registra caminho + SHA-256 da
fonte na auditoria, e campo ausente é declarado ausente — nunca preenchido
com chute. CVE com CVSS/EPSS/KEV presentes é priorizada pelo threat_intel;
item sem CVE vira alerta com a severidade que o arquivo declarar (ou
risco desconhecido = 0, dito explicitamente). Nenhuma rede é acessada.
"""
from __future__ import annotations
import csv, hashlib, io, json
from datetime import datetime, timezone
from pathlib import Path
from .tools import Finding, threat_intel


class GlobalSocBlocked(Exception):
    """Fonte local ilegível/ausente — nada é inventado para compensar."""


def _itens_de_json(dados) -> list[dict]:
    if isinstance(dados, list):
        return [d for d in dados if isinstance(d, dict)]
    if isinstance(dados, dict):
        for chave in ("items", "itens", "alertas", "alerts", "cves",
                      "findings", "eventos", "events"):
            if isinstance(dados.get(chave), list):
                return [d for d in dados[chave] if isinstance(d, dict)]
        return [dados]
    return []


def ler_fonte(caminho) -> dict:
    """Lê export local JSON/CSV do GlobalSOC. Retorna itens + metadados."""
    p = Path(caminho)
    if not p.exists():
        raise GlobalSocBlocked(f"fonte GlobalSOC não encontrada: {p}")
    bruto = p.read_bytes()
    texto = bruto.decode("utf-8", errors="replace")
    try:
        if p.suffix.lower() == ".csv":
            itens = list(csv.DictReader(io.StringIO(texto)))
        else:
            itens = _itens_de_json(json.loads(texto))
    except (ValueError, csv.Error) as e:
        raise GlobalSocBlocked(f"fonte GlobalSOC ilegível ({p}): {e}")
    return {"arquivo": str(p),
            "sha256": hashlib.sha256(bruto).hexdigest(),
            "itens": itens, "total": len(itens),
            "lido_em": datetime.now(timezone.utc).isoformat()}


def _num(valor):
    try:
        return float(valor)
    except (TypeError, ValueError):
        return None


def _verdadeiro(valor) -> bool:
    return valor is True or str(valor).strip().lower() in (
        "true", "sim", "1", "yes")


def findings_globalsoc(agent, caminho, limite: int = 20) -> list[Finding]:
    fonte = ler_fonte(caminho)
    agent.audit.append("globalsoc_fonte",
                       {"arquivo": fonte["arquivo"],
                        "sha256": fonte["sha256"],
                        "itens": fonte["total"]})
    findings = []
    for item in fonte["itens"][:limite]:
        cve = str(item.get("cve") or item.get("cve_id") or "").strip()
        cvss, epss = _num(item.get("cvss")), _num(item.get("epss"))
        kev = _verdadeiro(item.get("kev"))
        origem = str(item.get("fonte") or item.get("source") or
                     "não declarada no arquivo")
        if cve and cvss is not None and epss is not None:
            f = threat_intel(cve, cvss, epss, kev)
            f.tool = "globalsoc"
            f.title = f"GlobalSOC · {f.title}"
            f.evidence.update({"arquivo_fonte": fonte["arquivo"],
                               "sha256_fonte": fonte["sha256"],
                               "fonte_declarada": origem})
            findings.append(f)
        elif cve:
            faltando = [n for n, v in (("cvss", cvss), ("epss", epss))
                        if v is None]
            findings.append(Finding(
                "globalsoc", f"GlobalSOC · {cve.upper()} sem score completo",
                0, [f"Arquivo não traz {', '.join(faltando)} — risco não "
                    "calculado, nenhum valor inventado."],
                {"cve": cve.upper(), "arquivo_fonte": fonte["arquivo"],
                 "sha256_fonte": fonte["sha256"],
                 "fonte_declarada": origem},
                ["Exportar do GlobalSOC com CVSS/EPSS/KEV para priorizar."]))
        else:
            titulo = str(item.get("titulo") or item.get("title") or
                         item.get("tipo") or item.get("type") or
                         "alerta sem título no arquivo")
            sev = _num(item.get("severidade") or item.get("severity") or
                       item.get("risco") or item.get("risk"))
            risco = int(min(100, max(0, sev))) if sev is not None else 0
            motivos = [f"Severidade declarada no arquivo: {sev:g}/100."
                       if sev is not None else
                       "Arquivo não declara severidade — risco "
                       "desconhecido (0), nenhum valor inventado."]
            findings.append(Finding(
                "globalsoc", f"GlobalSOC · {titulo}"[:120], risco, motivos,
                {"arquivo_fonte": fonte["arquivo"],
                 "sha256_fonte": fonte["sha256"],
                 "fonte_declarada": origem,
                 "item_resumo": {k: str(v)[:120] for k, v in
                                 list(item.items())[:8]}},
                ["Confrontar com o GlobalSOC e a rodada autorizada."]))
    if fonte["total"] > limite:
        findings.append(Finding(
            "globalsoc", "GlobalSOC · itens além do limite de leitura", 0,
            [f"Arquivo tem {fonte['total']} itens; lidos os primeiros "
             f"{limite}. Nada foi descartado em silêncio."],
            {"arquivo_fonte": fonte["arquivo"],
             "sha256_fonte": fonte["sha256"]}, []))
    return findings


# --- GlobalSOC AO VIVO (API local do operador) ----------------------------
# Cliente HTTP stdlib para a API do GlobalSOC rodando na máquina/rede do
# operador (padrão http://127.0.0.1:8000, endpoints reais /api/health,
# /api/overview, /api/vulnerabilities). URL configurável, token opcional
# SÓ via ambiente (DEXX_GLOBALSOC_TOKEN — nunca em argumento/auditoria),
# timeout curto e teto de resposta. Offline/erro/timeout/JSON inválido:
# declara INDISPONÍVEL e não inventa nenhum dado.
import os, urllib.error, urllib.parse, urllib.request

URL_PADRAO = "http://127.0.0.1:8000"
MAX_RESPOSTA_BYTES = 2 * 1024 * 1024


def _url_base_valida(url: str) -> str:
    partes = urllib.parse.urlparse((url or "").strip())
    if partes.scheme not in ("http", "https") or not partes.hostname:
        raise GlobalSocBlocked(
            f"URL do GlobalSOC inválida: {url!r} "
            "(esperado http(s)://host[:porta])")
    if partes.username or partes.password:
        raise GlobalSocBlocked(
            "URL do GlobalSOC com credencial embutida é recusada; "
            "use DEXX_GLOBALSOC_TOKEN no ambiente")
    caminho = partes.path.rstrip("/")
    return urllib.parse.urlunparse(
        (partes.scheme, partes.netloc, caminho, "", "", ""))


def _get_json(base, caminho, token, timeout, opener):
    req = urllib.request.Request(
        base + caminho,
        headers={"Accept": "application/json",
                 "User-Agent": "dexx-agente-soc/globalsoc-ao-vivo",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    abrir = opener or urllib.request.urlopen
    with abrir(req, timeout=timeout) as resp:
        bruto = resp.read(MAX_RESPOSTA_BYTES + 1)
    if len(bruto) > MAX_RESPOSTA_BYTES:
        raise GlobalSocBlocked(f"resposta de {caminho} acima do teto de "
                               f"{MAX_RESPOSTA_BYTES} bytes")
    return json.loads(bruto.decode("utf-8", errors="replace")), bruto


def findings_globalsoc_ao_vivo(agent, base_url=None, token=None,
                               timeout: float = 5.0, limite: int = 10,
                               opener=None) -> list[Finding]:
    """Consulta o GlobalSOC ao vivo e prioriza CVE/alerta no relatório.

    Sem GlobalSOC rodando na URL: um finding declara indisponível com o
    erro real — nenhum número é inventado para preencher o relatório.
    """
    base = _url_base_valida(
        base_url or os.environ.get("DEXX_GLOBALSOC_URL") or URL_PADRAO)
    token = token if token is not None else os.environ.get(
        "DEXX_GLOBALSOC_TOKEN") or None
    consultado_em = datetime.now(timezone.utc).isoformat()
    try:
        health, _ = _get_json(base, "/api/health", token, timeout, opener)
        overview, _ = _get_json(base, "/api/overview", token, timeout,
                                opener)
        vulns, bruto_vulns = _get_json(base, "/api/vulnerabilities",
                                       token, timeout, opener)
    except GlobalSocBlocked:
        raise
    except Exception as e:  # offline, timeout, HTTP, JSON inválido
        detalhe = f"{type(e).__name__}: {e}"[:200]
        agent.audit.append("globalsoc_ao_vivo_indisponivel",
                           {"url": base, "erro": detalhe,
                            "consultado_em": consultado_em})
        return [Finding(
            "globalsoc", "GlobalSOC ao vivo INDISPONÍVEL", 0,
            [f"Não consegui consultar {base} ({detalhe}). Nenhum dado "
             "foi inventado: sem GlobalSOC rodando, esta seção fica "
             "vazia de propósito."],
            {"perfil": "globalsoc-ao-vivo", "alvo": base, "url": base,
             "erro": detalhe, "consultado_em": consultado_em,
             "dry_run": False},
            ["Subir o GlobalSOC local (ex.: PYTHONPATH=backend python3 "
             "-m globalsoc.cli serve) ou corrigir --globalsoc-url / "
             "DEXX_GLOBALSOC_URL e rodar de novo."])]
    if not isinstance(vulns, list):
        vulns = _itens_de_json(vulns)
    sha = hashlib.sha256(bruto_vulns).hexdigest()
    agent.audit.append("globalsoc_ao_vivo", {
        "url": base, "health": health if isinstance(health, dict) else {},
        "vulnerabilidades": len(vulns), "sha256_resposta": sha,
        "consultado_em": consultado_em,
        "token_usado": bool(token)})  # valor do token nunca entra
    findings = []
    if isinstance(overview, dict):
        findings.append(Finding(
            "globalsoc",
            "GlobalSOC ao vivo · visão geral "
            f"({overview.get('sources_operational', '?')}/"
            f"{overview.get('sources_registered', '?')} fontes "
            "operacionais)", 0,
            [f"Publicações coletadas: {overview.get('publications', '?')}; "
             f"vulnerabilidades: {overview.get('vulnerabilities', '?')} "
             f"({overview.get('kev', '?')} em KEV).",
             str(overview.get("coverage_note") or
                 "Cobertura = fontes operacionais do GlobalSOC.")],
            {"perfil": "globalsoc-ao-vivo", "alvo": base, "url": base,
             "health": health, "overview": overview,
             "consultado_em": consultado_em, "dry_run": False},
            ["Priorizar as CVE abaixo junto das checagens autorizadas."]))

    def _score(item):
        avaliacao = item.get("assessment") or {}
        if _num(avaliacao.get("score")) is not None:
            return float(avaliacao["score"])
        cvss, epss = _num(item.get("cvss")), _num(item.get("epss"))
        if cvss is not None and epss is not None:
            return cvss * 6 + epss * 30 + (25 if _verdadeiro(
                item.get("kev")) else 0)
        return -1.0

    for item in sorted((i for i in vulns if isinstance(i, dict)),
                       key=_score, reverse=True)[:limite]:
        cve = str(item.get("cve") or item.get("cve_id") or "").strip()
        cvss, epss = _num(item.get("cvss")), _num(item.get("epss"))
        kev = _verdadeiro(item.get("kev"))
        avaliacao = item.get("assessment") or {}
        evidencia = {"perfil": "globalsoc-ao-vivo", "alvo": base,
                     "url": base, "endpoint": "/api/vulnerabilities",
                     "sha256_resposta": sha,
                     "consultado_em": consultado_em, "dry_run": False,
                     "vendor": item.get("vendor"),
                     "product": item.get("product"),
                     "name": item.get("name"),
                     "ransomware": item.get("ransomware"),
                     "due_date": item.get("due_date")}
        if cve and _num(avaliacao.get("score")) is not None:
            risco = int(min(100, max(0, round(
                float(avaliacao["score"])))))
            motivos = [f"Score GlobalSOC {avaliacao['score']}/100 "
                       f"(banda {avaliacao.get('band', '?')}, incerteza "
                       f"{avaliacao.get('uncertainty', '?')})."]
            motivos += [str(x) for x in avaliacao.get("evidence", [])]
            if avaliacao.get("missing"):
                motivos.append("Campos ausentes na fonte: "
                               + ", ".join(avaliacao["missing"])
                               + " — nada inventado.")
            findings.append(Finding(
                "globalsoc", f"GlobalSOC ao vivo · {cve.upper()}", risco,
                motivos, {**evidencia, "cve": cve.upper(), "cvss": cvss,
                          "epss": epss, "kev": kev},
                ["Confrontar com o inventário autorizado: se o produto "
                 "existe no cliente, corrigir/mitigar na prioridade da "
                 "banda."]))
        elif cve and cvss is not None and epss is not None:
            f = threat_intel(cve, cvss, epss, kev)
            f.tool = "globalsoc"
            f.title = f"GlobalSOC ao vivo · {f.title}"
            f.evidence.update(evidencia)
            findings.append(f)
        elif cve:
            faltando = [n for n, v in (("cvss", cvss), ("epss", epss))
                        if v is None]
            findings.append(Finding(
                "globalsoc",
                f"GlobalSOC ao vivo · {cve.upper()} sem score completo",
                0,
                [f"API não traz {', '.join(faltando)} nem assessment — "
                 "risco não calculado, nenhum valor inventado."],
                {**evidencia, "cve": cve.upper(), "cvss": cvss,
                 "epss": epss, "kev": kev},
                ["Coletar de novo no GlobalSOC para completar a fonte."]))
    if len(vulns) > limite:
        findings.append(Finding(
            "globalsoc", "GlobalSOC ao vivo · CVE além do limite", 0,
            [f"API retornou {len(vulns)} vulnerabilidades; priorizadas "
             f"as {limite} de maior score. Nada descartado em silêncio."],
            {"perfil": "globalsoc-ao-vivo", "alvo": base, "url": base,
             "total": len(vulns), "dry_run": False}, []))
    return findings
