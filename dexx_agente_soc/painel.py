"""Painel visual local em HTML, gerado do relatório — sem servidor.

Arquivo único autocontido (CSS inline, nenhuma fonte/script/recurso
externo): abre no navegador do operador com file://. Tudo que vem do
log/relatório é escapado (log é conteúdo externo = dado, nunca HTML).
"""
from __future__ import annotations
import html, json, os, re
from datetime import datetime
from pathlib import Path
from .tools import Finding

_SEV_COR = {"CRÍTICO": "#c0392b", "ALTO": "#e67e22",
            "ATENÇÃO": "#b7950b", "INFO": "#2471a3"}


def _sev(risco: int) -> str:
    return ("CRÍTICO" if risco >= 85 else "ALTO" if risco >= 70 else
            "ATENÇÃO" if risco >= 40 else "INFO")


def _esc(valor) -> str:
    return html.escape(str(valor), quote=True)


def gerar_painel_html(findings, titulo: str = "DEXX Agente SOC — Painel",
                      gerado_em: str | None = None) -> str:
    findings = list(findings)
    risco_max = max((f.risk for f in findings), default=0)
    contagem = {s: 0 for s in _SEV_COR}
    for f in findings:
        contagem[_sev(f.risk)] += 1
    quando = gerado_em or datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    cards = "".join(
        f'<div class="card"><div class="num" style="color:{cor}">{n}</div>'
        f'<div class="rot">{sev}</div></div>'
        for sev, cor in _SEV_COR.items() for n in [contagem[sev]])
    linhas = []
    for f in sorted(findings, key=lambda x: -x.risk):
        sev = _sev(f.risk)
        motivos = "".join(f"<li>{_esc(m)}</li>" for m in f.reasons)
        passos = "".join(f"<li>{_esc(p)}</li>" for p in f.next_steps)
        evidencia = _esc(json.dumps(f.evidence or {}, ensure_ascii=False,
                                    indent=1, default=str)[:4000])
        linhas.append(
            f'<section class="achado" style="border-left:6px solid '
            f'{_SEV_COR[sev]}"><h2><span class="sev" style="background:'
            f'{_SEV_COR[sev]}">{sev} {f.risk}/100</span> {_esc(f.title)}'
            f'</h2><p class="tool">ferramenta: {_esc(f.tool)}</p>'
            + (f"<ul>{motivos}</ul>" if motivos else "")
            + (f"<h3>Próximos passos</h3><ul>{passos}</ul>" if passos else "")
            + f"<details><summary>Evidência</summary><pre>{evidencia}"
              "</pre></details></section>")
    corpo = "".join(linhas) or \
        '<section class="achado"><h2>Nenhum achado</h2><p>Sem alerta ' \
        'nesta rodada — isso não prova ausência de ataque.</p></section>'
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(titulo)}</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
margin:0;background:#10141c;color:#e8ecf3}}
header{{padding:24px 20px 8px}} h1{{margin:0 0 4px;font-size:26px}}
.sub{{color:#9fb0c3;margin:0}} main{{padding:16px 20px 32px;max-width:980px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.card{{background:#1a2130;border:1px solid #2b3648;border-radius:12px;
padding:14px 20px;min-width:110px;text-align:center}}
.num{{font-size:32px;font-weight:800}} .rot{{color:#9fb0c3;font-size:13px}}
.achado{{background:#161d2a;border:1px solid #2b3648;border-radius:12px;
padding:16px 18px;margin:14px 0}} .achado h2{{font-size:18px;margin:0 0 8px}}
.sev{{color:#fff;border-radius:999px;padding:2px 10px;font-size:13px;
vertical-align:middle}} .tool{{color:#9fb0c3;margin:0 0 8px}}
pre{{white-space:pre-wrap;word-break:break-word;background:#0b0f16;
padding:12px;border-radius:8px;overflow:auto}}
footer{{color:#9fb0c3;padding:0 20px 24px;font-size:13px}}
</style></head><body>
<header><h1>🛡️ {_esc(titulo)}</h1>
<p class="sub">Gerado localmente em {_esc(quando)} · risco máximo
<strong>{risco_max}/100</strong> · {len(findings)} achado(s) ·
@dexx.offsec</p></header>
<main><div class="cards">{cards}</div>{corpo}</main>
<footer>Painel local sem servidor externo. Score é heurística
explicável, não garantia de segurança nem de comprometimento.</footer>
</body></html>
"""


def salvar_painel(findings, destino, titulo: str =
                  "DEXX Agente SOC — Painel") -> Path:
    destino = Path(destino).expanduser()
    if destino.suffix.lower() not in (".html", ".htm"):
        raise ValueError("painel deve ser arquivo .html")
    destino.parent.mkdir(parents=True, exist_ok=True)
    texto = gerar_painel_html(findings, titulo=titulo)
    tmp = destino.with_suffix(destino.suffix + ".tmp")
    tmp.write_text(texto, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(destino)
    return destino


def findings_de_relatorio_markdown(texto: str) -> list[Finding]:
    """Relatório Markdown do agente -> achados p/ painel.

    Lê seções `## título — risco NN/100 (ferramenta: x)` e os bullets
    seguintes como motivos. Seção sem risco vira INFO 0 declarado.
    """
    achados: list[Finding] = []
    secoes = re.split(r"(?m)^##\s+", texto)
    for secao in secoes[1:]:
        linhas = secao.strip().splitlines()
        if not linhas:
            continue
        cabecalho = linhas[0].strip()
        m = re.search(r"risco\s+(\d{1,3})/100", cabecalho)
        risco = min(int(m.group(1)), 100) if m else 0
        ferramenta = "relatorio"
        mf = re.search(r"\(ferramenta:\s*([^)]+)\)", cabecalho)
        if mf:
            ferramenta = mf.group(1).strip()
        titulo = re.sub(r"\s*—\s*risco\s+\d{1,3}/100.*$", "",
                        cabecalho).strip()
        motivos = [l[2:].strip() for l in linhas[1:]
                   if l.strip().startswith("- ")][:12]
        achados.append(Finding(
            ferramenta, titulo, risco, motivos,
            {"origem": "relatório Markdown local",
             "risco_declarado": bool(m)}, []))
    return achados


def painel_de_relatorio(caminho_relatorio, destino) -> Path:
    texto = Path(caminho_relatorio).expanduser().read_text(
        encoding="utf-8", errors="replace")
    return salvar_painel(findings_de_relatorio_markdown(texto), destino)
