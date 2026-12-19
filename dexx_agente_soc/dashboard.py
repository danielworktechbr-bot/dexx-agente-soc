"""Dashboard SOC visual local — snapshot HTML ou servidor localhost.

Central de monitoramento do DEXX Agente SOC: risco, alertas por
severidade, acessos web linha a linha, achados SIEM/EDR, catálogo
Kali, antes/depois da rodada autônoma (quando houver) e TODOS os
comandos do agente como cards copy-paste com governança e limite.

Governança igual a `logs`/`siem-edr`: autorização + aprovador
obrigatórios, registrados na auditoria hash-chain (contagens, nunca
conteúdo inteiro). Arquivo único autocontido (CSS inline, zero CDN,
zero recurso externo); tudo que vem de log/export é escapado (log é
conteúdo externo = dado, nunca HTML). Servidor só em localhost:
sem autenticação além do bind local — quem tem acesso à máquina/
sessão local vê o dashboard; não exponha a porta.
"""
from __future__ import annotations

import html
import json
import math
import os
from collections import Counter
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .acesso_web import parse_linha_web
from .autonomo import RegistroRodadas
from .catalogo import coletar_catalogo
from .logs import _arquivos_de as _arquivos_logs
from .logs import _ler_linhas, _normalizar, findings_logs
from .siem_edr import findings_siem_edr
from .tools import Finding

HOSTS_LOCAIS = {"127.0.0.1", "localhost", "::1"}
MAX_ACESSOS_TELA = 80
MAX_ACHADOS_TELA = 50

# Todos os comandos do agente: (comando, categoria, descrição,
# copy-paste, governança, limite honesto). Fonte única dos cards —
# teste garante que nenhum comando da CLI fica de fora.
COMANDOS = [
    ("demo", "Análise",
     "Demonstração com dados sintéticos (golpe + CVE).",
     "python3 -m dexx_agente_soc demo",
     "Sem alvo real; nenhum pacote.",
     "Dados sintéticos rotulados — não é varredura nem prova."),
    ("analisar", "Análise",
     "Analisa link/mensagem/Pix suspeito com score explicável.",
     'python3 -m dexx_agente_soc analisar "URGENTE conta bloqueada, '
     'clique https://bit.ly/exemplo e faça o pix"',
     "Leitura local; não clica, não acessa o link.",
     "Heurística: ausência de sinal não garante que é seguro."),
    ("cve", "Análise",
     "Prioriza CVE por CVSS + EPSS + KEV.",
     "python3 -m dexx_agente_soc cve CVE-2026-12345 --cvss 9.8 "
     "--epss 0.92 --kev",
     "Dados fornecidos pelo operador; nenhuma rede.",
     "Score de prioridade, não prova de exploração no seu ambiente."),
    ("hunt", "OSINT",
     "Pegada pública de username (catálogo DEXX Hunt, 773 sites).",
     'python3 -m dexx_agente_soc hunt usuario.exemplo '
     '--aprovar "Daniel Medeiros"',
     "Ação externa: aprovação humana registrada obrigatória.",
     "Só perfil público; a consulta de rede roda no Hunt, não aqui."),
    ("offsec", "Varredura",
     "Varredura Kali autorizada (nmap serviços/portas, argv fixo).",
     "python3 -m dexx_agente_soc offsec --perfil nmap-servicos "
     "--alvo 192.168.1.5 --autorizacao-ref LAB-PROPRIO "
     '--autorizante "Daniel Medeiros" --escopo 192.168.1.5 '
     '--janela-inicio 2026-12-19T03:00:00-03:00 '
     '--janela-fim 2026-12-19T06:00:00-03:00 '
     '--aprovar "Daniel Medeiros"',
     "Autorização escrita + escopo exato + janela + aprovação; "
     "dry-run padrão, --executar coleta de verdade.",
     "Sem exploit/evasão; fora do escopo ou da janela bloqueia."),
    ("web", "Varredura",
     "Checagem TLS/HTTP/DNS autorizada de domínio.",
     "python3 -m dexx_agente_soc web --perfil tls "
     "--alvo empresa.com.br --autorizacao-ref OS-001 "
     '--autorizante "Dono do sistema" --escopo empresa.com.br '
     '--aprovar "Daniel Medeiros" --executar',
     "Mesma governança do offsec; dry-run sem --executar.",
     "Timeout vira INDISPONÍVEL risco 40 — não verificado ≠ seguro."),
    ("iniciar", "Autonomia",
     "Comando único: demo + CVE + varredura autorizada (+ web).",
     "python3 -m dexx_agente_soc iniciar --alvo 192.168.1.5 "
     "--web tls,http,dns --autorizacao-ref LAB-PROPRIO "
     '--autorizante "Daniel Medeiros" --escopo 192.168.1.5 '
     '--aprovar "Daniel Medeiros"',
     "Janela automática; dry-run padrão; escopo fechado.",
     "Não substitui autorização escrita do dono do sistema."),
    ("voz", "Autonomia",
     "Voz local gratuita: frase vira plano governado, confirma, "
     "executa e fala o resumo.",
     'python3 -m dexx_agente_soc voz "iniciar varredura no '
     '192.168.1.5" --autorizacao-ref LAB-PROPRIO '
     '--autorizante "Daniel Medeiros" --escopo 192.168.1.5 '
     '--aprovar "Daniel Medeiros"',
     "Confirmação explícita (SIM/--confirmar) antes de executar.",
     "Voz robótica local (espeak-ng/SAPI); sem motor cai p/ texto; "
     "nunca comando livre."),
    ("autonomo", "Autonomia",
     "Especialista autônoma: agenda, coleta, antes/depois, memória "
     "por cliente, relatório assinado.",
     'python3 -m dexx_agente_soc autonomo --agora --executar '
     '--cliente "Lab Proprio" --alvos 192.168.1.5 '
     '--perfis nmap-servicos,tls,http,dns '
     '--autorizacao-ref LAB-PROPRIO '
     '--autorizante "Daniel Medeiros" --escopo 192.168.1.5 '
     '--aprovar "Daniel Medeiros" --logs /var/log/auth.log '
     '--relatorio relatorio.md --assinar',
     "Freio humano: alvo/perfil novo bloqueia sem "
     "--confirmar-novos; dry-run sem --executar.",
     "Agenda só imprime cron/systemd/schtasks — não instala nada."),
    ("logs", "SOC",
     "Varredura/monitoramento de logs locais, acesso web linha a "
     "linha em tempo real.",
     "python3 -m dexx_agente_soc logs /var/log/auth.log "
     "--tempo-real --falar --autorizacao-ref LAB-PROPRIO "
     '--aprovar "Daniel Medeiros"',
     "Autorização + aprovador; auditoria com SHA-256 das fontes.",
     "Só log onde o agente roda ou arquivo entregue/coletado; "
     "sem alerta ≠ sem ataque."),
    ("globalsoc-ao-vivo", "SOC",
     "Consulta a API local do GlobalSOC rodando e prioriza CVE.",
     "python3 -m dexx_agente_soc globalsoc-ao-vivo "
     "--url http://127.0.0.1:8000",
     "Token só via DEXX_GLOBALSOC_TOKEN; credencial na URL recusada.",
     "Offline declara INDISPONÍVEL — nenhum dado inventado."),
    ("nmap-arquivo", "Varredura",
     "Parser estruturado de saída nmap já coletada (-oN).",
     "python3 -m dexx_agente_soc nmap-arquivo "
     "examples/saida-nmap-exemplo.txt",
     "Arquivo local; nenhuma varredura é executada.",
     "Versão ausente é declarada; open|filtered não vira aberta."),
    ("verificar-assinatura", "Relatório",
     "Verifica relatório assinado (HMAC local).",
     "python3 -m dexx_agente_soc verificar-assinatura relatorio.md",
     "Chave local 0600 em ~/.dexx-agente-soc.",
     "Integridade/origem local — não é certificado ICP-Brasil."),
    ("painel", "Relatório",
     "Painel visual HTML gerado do relatório Markdown.",
     "python3 -m dexx_agente_soc painel relatorio.md "
     "--saida painel.html",
     "Arquivo local autocontido, sem servidor.",
     "Estático: regenerar a cada rodada p/ atualizar."),
    ("coletar-logs", "SOC",
     "Coleta autorizada de log de outra máquina via SCP.",
     "python3 -m dexx_agente_soc coletar-logs --host 192.168.1.5 "
     "--usuario daniel --caminho-remoto /var/log/nginx/access.log "
     "--destino access.log --autorizacao-ref LAB-PROPRIO "
     '--autorizante "Daniel Medeiros" --escopo 192.168.1.5 '
     '--aprovar "Daniel Medeiros"',
     "Dry-run padrão; --executar usa chave SSH do operador, "
     "host key estrito, senha nunca pedida/guardada.",
     "Precisa de chave SSH + host conhecido; sem rede, use arquivo "
     "entregue + logs."),
    ("rastreio", "Relatório",
     "Rastreio transparente de abertura de e-mail (pixel 1x1).",
     "python3 -m dexx_agente_soc rastreio nova-campanha validacao "
     '--base-legal "consentimento" --transparencia',
     "Base legal (LGPD) + transparência obrigatórias; sem IP/UA.",
     "Pixel bloqueado/pré-carregado: abertura ≠ prova de leitura."),
    ("siem-edr", "SOC",
     "Ingestão de alertas SIEM/EDR exportados (Wazuh/CEF/Defender).",
     "python3 -m dexx_agente_soc siem-edr "
     "examples/siem-edr-exemplo.jsonl "
     '--autorizacao-ref LAB-PROPRIO --aprovar "Daniel Medeiros"',
     "Autorização + aprovador; segredo mascarado; tetos declarados.",
     "Não substitui o SIEM/EDR, sem agente no endpoint, sem "
     "contenção automática."),
    ("catalogo", "Catálogo",
     "Catálogo governado de ferramentas Kali (42, 13 categorias, "
     "forense).",
     "python3 -m dexx_agente_soc catalogo --categoria forense",
     "Só inventário PATH + versão por argv fixo seguro.",
     "Instalada ≠ liberada; sqlmap/hydra/john/hashcat/metasploit/"
     "aircrack = somente lab pessoal, fora do vendável."),
    ("dashboard", "SOC",
     "Esta central: snapshot HTML ou servidor localhost ao vivo.",
     "python3 -m dexx_agente_soc dashboard --servir 8765 "
     '--autorizacao-ref LAB-PROPRIO --aprovar "Daniel Medeiros"',
     "Autorização + aprovador; bind só localhost.",
     "Sem autenticação além do bind local — não exponha a porta; "
     "snapshot é estático."),
]

_SEV_COR = {"CRÍTICO": "#ff4d5e", "ALTO": "#ff8a3d",
            "ATENÇÃO": "#ffc93d", "INFO": "#3da9fc"}
LIMITES = [
    "Dashboard local: snapshot estático ou servidor só em localhost "
    "(127.0.0.1) — sem autenticação além do bind local; quem acessa "
    "a máquina/sessão local vê os dados. Não exponha a porta.",
    "Lê só os arquivos apontados (logs/exports onde o agente roda ou "
    "entregues/coletados com autorização); ausência de alerta não "
    "prova ausência de ataque.",
    "Score é heurística explicável, não garantia de segurança nem de "
    "comprometimento. Exemplo sintético é rotulado como sintético.",
    "Nenhum recurso externo: HTML autocontido, zero CDN; dado de "
    "log/export é escapado e segredo em caminho/query é mascarado.",
]


class DashboardBlocked(Exception):
    pass


def _sev(risco: int) -> str:
    return ("CRÍTICO" if risco >= 85 else "ALTO" if risco >= 70 else
            "ATENÇÃO" if risco >= 40 else "INFO")


def _esc(valor) -> str:
    return html.escape(str(valor), quote=True)


def _exigir_governanca(autorizacao_ref: str, aprovador: str) -> None:
    if not str(autorizacao_ref).strip():
        raise DashboardBlocked(
            "sem referência de autorização do dono dos logs/alertas "
            "— dashboard é governado")
    if not str(aprovador).strip():
        raise DashboardBlocked(
            "sem aprovador humano registrado — dashboard é governado")


def fontes_padrao() -> tuple[list[str], list[str]]:
    """Exemplos sintéticos do repositório (rotulados na tela)."""
    base = Path(__file__).resolve().parent.parent / "examples"
    logs = [str(base / n) for n in
            ("access-exemplo.log", "error-exemplo.log",
             "auth-exemplo.log") if (base / n).exists()]
    siem = [str(base / "siem-edr-exemplo.jsonl")] \
        if (base / "siem-edr-exemplo.jsonl").exists() else []
    if not logs and not siem:
        raise DashboardBlocked(
            "exemplos não encontrados nesta instalação — aponte "
            "--logs e/ou --siem-edr com arquivos autorizados")
    return logs, siem


def _acessos_de_logs(caminhos) -> list[dict]:
    """Linhas de acesso/erro web dos arquivos apontados (mascaradas)."""
    if not caminhos:
        return []
    arquivos, _ = _arquivos_logs(caminhos)
    acessos = []
    for p in arquivos:
        linhas, _meta = _ler_linhas(p)
        for evento in _normalizar(linhas, str(p)):
            web = parse_linha_web(evento["texto"], evento["fonte"])
            if web:
                acessos.append(web)
    return acessos


def _antes_depois(diretorio, cliente) -> dict | None:
    if not diretorio:
        return None
    rodada = RegistroRodadas(
        Path(diretorio).expanduser() / "rodadas.json").ultima(cliente)
    if not rodada:
        return None
    comp = rodada.get("comparacao") or {}
    return {
        "cliente": rodada.get("cliente"),
        "ts": rodada.get("ts"),
        "dry_run": bool(rodada.get("dry_run")),
        "risco_max": max((i.get("risco", 0)
                          for i in rodada.get("itens", [])), default=0),
        "itens": rodada.get("itens", []),
        "resumo": comp.get("resumo", ""),
        "alertas": comp.get("alertas", []),
        "primeira_rodada": bool(comp.get("primeira_rodada")),
    }


def _eh_resumo(finding: Finding) -> bool:
    return "total_alertas" in (finding.evidence or {})


def coletar_dados_dashboard(agent, logs=None, siem_edr=None,
                            autorizacao_ref: str = "",
                            aprovador: str = "",
                            diretorio=None, cliente=None,
                            incluir_catalogo: bool = True,
                            catalogo_dados: dict | None = None,
                            sintetico: bool = False) -> dict:
    """Coleta governada p/ o dashboard. Sem inventar: fonte ausente
    é declarada; antes/depois só se houver rodada registrada."""
    _exigir_governanca(autorizacao_ref, aprovador)
    logs = list(logs or [])
    siem_edr = list(siem_edr or [])
    if not logs and not siem_edr:
        logs, siem_edr = fontes_padrao()
        sintetico = True
    achados_logs = findings_logs(
        agent, logs, autorizacao_ref=autorizacao_ref,
        aprovador=aprovador) if logs else []
    achados_siem = findings_siem_edr(
        agent, siem_edr, autorizacao_ref=autorizacao_ref,
        aprovador=aprovador) if siem_edr else []
    acessos = _acessos_de_logs(logs)
    alertas = [f for f in achados_logs + achados_siem
               if not _eh_resumo(f)]
    contagem = {s: 0 for s in _SEV_COR}
    for f in alertas:
        contagem[_sev(f.risk)] += 1
    catalogo = catalogo_dados
    if catalogo is None and incluir_catalogo:
        # Sem consultar versão: inventário rápido, nenhum subprocesso.
        catalogo = coletar_catalogo(consultar_versao=False)
    dados = {
        "gerado_em": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        "sintetico": sintetico,
        "autorizacao_ref": autorizacao_ref,
        "aprovador": aprovador,
        "fontes_logs": [Path(c).name for c in logs],
        "fontes_siem": [Path(c).name for c in siem_edr],
        "risco_max": max((f.risk for f in alertas), default=0),
        "contagem_severidade": contagem,
        "total_alertas": len(alertas),
        "achados_logs": achados_logs,
        "achados_siem": achados_siem,
        "acessos": acessos,
        "catalogo": catalogo,
        "antes_depois": _antes_depois(diretorio, cliente),
        "auditoria_registros": len(agent.audit.records),
        "auditoria_integra": agent.audit.verify(),
    }
    agent.audit.append("dashboard_gerado", {
        "sintetico": sintetico, "fontes_logs": dados["fontes_logs"],
        "fontes_siem": dados["fontes_siem"],
        "alertas": len(alertas), "acessos": len(acessos),
        "risco_max": dados["risco_max"],
        "autorizacao_ref": autorizacao_ref, "aprovador": aprovador})
    dados["auditoria_registros"] = len(agent.audit.records)
    dados["auditoria_integra"] = agent.audit.verify()
    return dados


def _gauge_svg(risco: int) -> str:
    """Medidor semicircular inline (sem JS, sem recurso externo)."""
    risco = max(0, min(100, int(risco)))
    # Arco de 180°: comprimento = pi * r (r=84)
    arco = math.pi * 84
    preenchido = arco * risco / 100
    cor = _SEV_COR[_sev(risco)]
    return (
        f'<svg viewBox="0 0 200 118" class="gauge" role="img" '
        f'aria-label="risco máximo {risco} de 100">'
        f'<path d="M16 104 A84 84 0 0 1 184 104" fill="none" '
        f'stroke="#232d42" stroke-width="16" stroke-linecap="round"/>'
        f'<path d="M16 104 A84 84 0 0 1 184 104" fill="none" '
        f'stroke="{cor}" stroke-width="16" stroke-linecap="round" '
        f'stroke-dasharray="{preenchido:.1f} {arco:.1f}"/>'
        f'<text x="100" y="88" text-anchor="middle" class="gauge-num" '
        f'fill="{cor}">{risco}</text>'
        f'<text x="100" y="108" text-anchor="middle" '
        f'class="gauge-rot">risco máximo /100 · {_sev(risco)}</text>'
        f'</svg>')


def _cartao_achado(f: Finding) -> str:
    sev = _sev(f.risk)
    motivos = "".join(f"<li>{_esc(m)}</li>" for m in f.reasons[:6])
    passos = "".join(f"<li>{_esc(p)}</li>" for p in f.next_steps[:4])
    evidencia = _esc(json.dumps(
        {k: v for k, v in (f.evidence or {}).items()
         if k not in ("fontes", "portas", "hosts")},
        ensure_ascii=False, indent=1, default=str)[:2500])
    return (
        f'<article class="achado" style="border-left:5px solid '
        f'{_SEV_COR[sev]}"><h3><span class="sev" '
        f'style="background:{_SEV_COR[sev]}">{sev} {f.risk}/100</span> '
        f'{_esc(f.title)}</h3>'
        + (f"<ul>{motivos}</ul>" if motivos else "")
        + (f'<p class="acao"><strong>Ação:</strong></p><ul>{passos}</ul>'
           if passos else "")
        + f"<details><summary>Evidência</summary><pre>{evidencia}</pre>"
          "</details></article>")


def _secao_achados(titulo: str, achados, vazio: str) -> str:
    alertas = [f for f in achados if not _eh_resumo(f)]
    resumos = [f for f in achados if _eh_resumo(f)]
    intro = "".join(
        f'<p class="resumo">{_esc(f.title)} — risco {f.risk}/100</p>'
        for f in resumos)
    corpo = "".join(_cartao_achado(f) for f in
                    sorted(alertas, key=lambda x: -x.risk)
                    [:MAX_ACHADOS_TELA]) or \
        f'<p class="vazio">{_esc(vazio)}</p>'
    extra = (f'<p class="vazio">… e mais '
             f'{len(alertas) - MAX_ACHADOS_TELA} alerta(s) fora da '
             "tela (teto de exibição declarado).</p>"
             if len(alertas) > MAX_ACHADOS_TELA else "")
    return (f'<section class="painel"><h2>{_esc(titulo)} '
            f'<span class="conta">{len(alertas)}</span></h2>'
            f"{intro}{corpo}{extra}</section>")


def _secao_acessos(acessos) -> str:
    linhas = []
    for e in acessos[-MAX_ACESSOS_TELA:]:
        ts = e.get("ts")
        hora = ts.strftime("%H:%M:%S") if ts else "--:--:--"
        if e.get("tipo") == "web_erro":
            linhas.append(
                f'<tr class="erro"><td>{hora}</td><td>⚠️ ERRO</td>'
                f'<td>{_esc(e.get("ip") or "-")}</td>'
                f'<td>{_esc(e.get("servidor") or "")} '
                f'[{_esc(e.get("nivel") or "")}]</td>'
                f'<td class="caminho">{_esc(e.get("caminho") or "")} '
                f'{_esc((e.get("mensagem") or "")[:90])}</td>'
                f'<td><span class="status s5">erro</span></td></tr>')
        else:
            status = int(e.get("status") or 0)
            classe = "s5" if status >= 500 else \
                "s4" if status >= 400 else "s2"
            linhas.append(
                f'<tr><td>{hora}</td><td>🌐</td>'
                f'<td>{_esc(e.get("ip") or "-")}</td>'
                f'<td>{_esc(e.get("metodo") or "")}</td>'
                f'<td class="caminho">'
                f'{_esc(e.get("caminho_mascarado") or "")}</td>'
                f'<td><span class="status {classe}">{status}</span>'
                "</td></tr>")
    status_conta = Counter(
        str(e.get("status")) for e in acessos
        if e.get("tipo") != "web_erro")
    ips = Counter(e.get("ip") for e in acessos if e.get("ip"))
    resumo = " · ".join(
        [f"{len(acessos)} acesso(s)/erro(s) lido(s)"]
        + [f"status {s}: {n}" for s, n in sorted(status_conta.items())]
        + ([f"top IP {ips.most_common(1)[0][0]} "
            f"({ips.most_common(1)[0][1]}x)"] if ips else []))
    corpo = ("".join(linhas) or
             '<tr><td colspan="6" class="vazio">Nenhuma linha de '
             "access/error.log reconhecida nas fontes apontadas — "
             "declarado, não inventado.</td></tr>")
    teto = (f'<p class="vazio">Mostrando as últimas '
            f"{MAX_ACESSOS_TELA} de {len(acessos)} linhas.</p>"
            if len(acessos) > MAX_ACESSOS_TELA else "")
    return (
        f'<section class="painel larga"><h2>Acessos web — linha a '
        f'linha <span class="conta">{len(acessos)}</span></h2>'
        f'<p class="resumo">{_esc(resumo)}</p><div class="tabela">'
        "<table><thead><tr><th>Hora</th><th></th><th>IP</th>"
        "<th>Método</th><th>Página</th><th>Status</th></tr></thead>"
        f"<tbody>{corpo}</tbody></table></div>{teto}</section>")


def _secao_catalogo(catalogo) -> str:
    if not catalogo:
        return ('<section class="painel"><h2>Catálogo Kali</h2>'
                '<p class="vazio">Catálogo não incluído nesta '
                "geração (--sem-catalogo).</p></section>")
    r = catalogo["resumo"]
    por_cat = []
    for cat in catalogo["categorias"]:
        itens = [x for x in catalogo["ferramentas"]
                 if x["categoria"] == cat]
        if not itens:
            continue
        inst = sum(1 for x in itens if x["instalado"])
        pct = round(100 * inst / len(itens)) if itens else 0
        por_cat.append(
            f'<div class="cat"><span>{_esc(cat)}</span>'
            f'<div class="barra"><i style="width:{pct}%"></i></div>'
            f"<b>{inst}/{len(itens)}</b></div>")
    return (
        '<section class="painel"><h2>Catálogo Kali governado</h2>'
        f'<p class="resumo">{r["instaladas"]}/{r["total"]} '
        f'instalada(s) nesta máquina · {r["no_agente"]} no agente · '
        f'{r["perfil_governado_futuro"]} perfil governado futuro · '
        f'{r["somente_lab_pessoal"]} somente lab pessoal '
        "(não vendável)</p>"
        + "".join(por_cat)
        + '<p class="vazio">Inventário local (PATH, sem consultar '
          "versão nesta tela). Instalada ≠ liberada: perfil novo só "
          "governado. Forense: só cópia autorizada, hash "
          "antes/depois, original intacto.</p></section>")


def _secao_antes_depois(ad) -> str:
    if not ad:
        return ('<section class="painel"><h2>Antes/depois</h2>'
                '<p class="vazio">Nenhuma rodada autônoma registrada '
                "neste diretório — sem base de comparação (declarado, "
                "não inventado). Rode <code>autonomo --agora</code> "
                "para criar a primeira.</p></section>")
    itens = "".join(
        f'<tr><td class="caminho">{_esc(i.get("chave", "?"))}</td>'
        f'<td>{_esc(i.get("titulo", ""))}</td>'
        f'<td><span class="sev" style="background:'
        f'{_SEV_COR[_sev(int(i.get("risco", 0)))]}">'
        f'{int(i.get("risco", 0))}/100</span></td></tr>'
        for i in sorted(ad["itens"],
                        key=lambda x: -int(x.get("risco", 0)))[:30])
    alertas = "".join(
        f'<li><strong>{_esc(a.get("nivel", ""))}</strong> '
        f'{_esc(a.get("mensagem", ""))}</li>' for a in ad["alertas"])
    return (
        '<section class="painel larga"><h2>Antes/depois — última '
        f'rodada</h2><p class="resumo">Cliente '
        f'{_esc(ad["cliente"] or "-")} · {_esc(ad["ts"] or "-")} · '
        f'{"dry-run" if ad["dry_run"] else "coleta real"} · risco '
        f'máx {ad["risco_max"]}/100</p>'
        f'<p>{_esc(ad["resumo"])}</p>'
        + (f"<ul>{alertas}</ul>" if alertas else "")
        + '<div class="tabela"><table><thead><tr><th>Checagem</th>'
          "<th>Título</th><th>Risco</th></tr></thead>"
        f"<tbody>{itens}</tbody></table></div></section>")


def _secao_comandos() -> str:
    cards = []
    for nome, categoria, descricao, comando, governanca, limite \
            in COMANDOS:
        cards.append(
            f'<article class="cmd"><header><code class="cmd-nome">'
            f"{_esc(nome)}</code>"
            f'<span class="cmd-cat">{_esc(categoria)}</span></header>'
            f"<p>{_esc(descricao)}</p>"
            f'<pre class="copiar">{_esc(comando)}</pre>'
            f'<p class="gov"><strong>Governança:</strong> '
            f"{_esc(governanca)}</p>"
            f'<p class="lim"><strong>Limite:</strong> '
            f"{_esc(limite)}</p></article>")
    return (
        '<section class="painel larga"><h2>Comandos do agente — '
        f'todos <span class="conta">{len(COMANDOS)}</span></h2>'
        '<p class="resumo">Copy-paste no Kali/Windows, na pasta do '
        "repositório. Governança e limite de cada um na tela — "
        "nenhum comando escondido.</p>"
        f'<div class="cmds">{"".join(cards)}</div></section>')


_CSS = """
*{box-sizing:border-box} body{margin:0;background:#070b14;color:#e8eef7;
font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header.topo{padding:22px 22px 6px;display:flex;flex-wrap:wrap;gap:14px;
align-items:center;justify-content:space-between;
background:linear-gradient(135deg,#0b1224,#101a33 55%,#1a0f1e);
border-bottom:1px solid #22304f}
h1{margin:0;font-size:27px;letter-spacing:.3px} h1 .x{color:#ff4d5e}
.marca{font-weight:700}.check{color:#3da9fc}
.sub{color:#93a5c0;margin:4px 0 0;font-size:14px}
.selo{border:1px solid #ffc93d;color:#ffc93d;border-radius:999px;
padding:3px 12px;font-size:13px;font-weight:700}
main{padding:16px 22px 30px;display:grid;gap:16px;
grid-template-columns:repeat(auto-fit,minmax(340px,1fr));
max-width:1500px;margin:0 auto}
.painel{background:#0d1526;border:1px solid #22304f;border-radius:16px;
padding:16px 18px;min-width:0}
.painel.larga{grid-column:1/-1}
.painel h2{margin:0 0 10px;font-size:18px}
.conta{background:#22304f;border-radius:999px;padding:1px 10px;
font-size:13px;color:#cfe0f5}
.resumo{color:#93a5c0;margin:0 0 10px;font-size:14px}
.vazio{color:#93a5c0;font-size:14px}
.hero{display:flex;gap:18px;align-items:center;flex-wrap:wrap}
.gauge{width:220px;max-width:100%}
.gauge-num{font-size:44px;font-weight:800}
.gauge-rot{font-size:11px;fill:#93a5c0}
.cards{display:grid;grid-template-columns:repeat(2,minmax(110px,1fr));
gap:10px;flex:1;min-width:240px}
.card{background:#111c33;border:1px solid #22304f;border-radius:12px;
padding:10px 14px;text-align:center}
.card .num{font-size:30px;font-weight:800}
.card .rot{color:#93a5c0;font-size:12px;letter-spacing:1px}
.achado{background:#0a1120;border:1px solid #1d2a47;border-radius:12px;
padding:12px 14px;margin:10px 0}
.achado h3{margin:0 0 8px;font-size:15px}
.sev{color:#fff;border-radius:999px;padding:2px 10px;font-size:12px;
font-weight:700;white-space:nowrap}
.achado ul{margin:6px 0;padding-left:18px;color:#c9d6ea;font-size:14px}
.acao{margin:8px 0 0;color:#93a5c0;font-size:13px}
pre{white-space:pre-wrap;word-break:break-word;background:#05080f;
border:1px solid #1d2a47;padding:10px;border-radius:8px;
overflow:auto;font-size:12.5px}
details summary{cursor:pointer;color:#93a5c0;font-size:13px}
.tabela{overflow:auto;max-height:460px;border:1px solid #1d2a47;
border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{padding:7px 10px;text-align:left;border-bottom:1px solid #16223c;
vertical-align:top}
th{color:#93a5c0;position:sticky;top:0;background:#0d1526}
td.caminho{font-family:ui-monospace,Consolas,monospace;
word-break:break-all}
tr.erro td{background:rgba(255,77,94,.07)}
.status{border-radius:999px;padding:1px 9px;font-weight:700;
font-size:12px}
.s2{background:#12351f;color:#4ade80}.s4{background:#3a2f10;color:#ffc93d}
.s5{background:#3d1220;color:#ff8a9a}
.cat{display:grid;grid-template-columns:120px 1fr 52px;gap:10px;
align-items:center;margin:6px 0;font-size:13.5px}
.barra{background:#16223c;border-radius:999px;height:9px;overflow:hidden}
.barra i{display:block;height:100%;background:linear-gradient(90deg,
#3da9fc,#4ade80)}
.cmds{display:grid;gap:12px;
grid-template-columns:repeat(auto-fill,minmax(320px,1fr))}
.cmd{background:#0a1120;border:1px solid #1d2a47;border-radius:12px;
padding:12px 14px;min-width:0}
.cmd header{display:flex;justify-content:space-between;gap:8px;
align-items:center}
.cmd-nome{font-size:16px;font-weight:800;color:#fff}
.cmd-cat{background:#22304f;color:#cfe0f5;border-radius:999px;
padding:1px 10px;font-size:12px;white-space:nowrap}
.cmd p{color:#c9d6ea;font-size:13.5px;margin:8px 0}
pre.copiar{border-left:4px solid #ff4d5e;color:#d7f9e3}
.gov{color:#9fd8ff!important}.lim{color:#ffd9a0!important}
footer{color:#93a5c0;padding:0 22px 26px;font-size:13px;
max-width:1500px;margin:0 auto}
footer li{margin:4px 0} code{font-family:ui-monospace,Consolas,monospace}
"""


def gerar_dashboard_html(dados: dict,
                         refresh_segundos: int | None = None) -> str:
    contagem = dados["contagem_severidade"]
    cards = "".join(
        f'<div class="card"><div class="num" style="color:{cor}">'
        f'{contagem[sev]}</div><div class="rot">{sev}</div></div>'
        for sev, cor in _SEV_COR.items())
    refresh = (f'<meta http-equiv="refresh" '
               f'content="{int(refresh_segundos)}">'
               if refresh_segundos else "")
    selo = ('<span class="selo">⚠️ EXEMPLO SINTÉTICO — nenhum dado '
            "real</span>" if dados["sintetico"] else
            '<span class="selo" style="border-color:#4ade80;'
            'color:#4ade80">FONTES APONTADAS PELO OPERADOR</span>')
    fontes = ", ".join(dados["fontes_logs"] + dados["fontes_siem"]) \
        or "nenhuma"
    limites = "".join(f"<li>{_esc(l)}</li>" for l in LIMITES)
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{refresh}<title>DEXX Agente SOC — Dashboard</title>
<style>{_CSS}</style></head><body>
<header class="topo"><div>
<h1>🛡️ DE<span class="x">XX</span> Agente SOC — Central</h1>
<p class="sub"><span class="marca">@dexx.offsec
<span class="check">✔</span></span> · gerado localmente em
{_esc(dados["gerado_em"])} · fontes: {_esc(fontes)} ·
autorização {_esc(dados["autorizacao_ref"])} · aprovador
{_esc(dados["aprovador"])} · auditoria hash-chain
{"íntegra" if dados["auditoria_integra"] else "NÃO íntegra"}
({dados["auditoria_registros"]} registros)</p></div>{selo}</header>
<main>
<section class="painel larga"><h2>Risco agora
<span class="conta">{dados["total_alertas"]} alerta(s)</span></h2>
<div class="hero">{_gauge_svg(dados["risco_max"])}
<div class="cards">{cards}</div></div></section>
{_secao_acessos(dados["acessos"])}
{_secao_achados("Alertas de logs", dados["achados_logs"],
                "Nenhum alerta de log nesta leitura — isso não "
                "prova ausência de ataque.")}
{_secao_achados("SIEM/EDR — achados", dados["achados_siem"],
                "Nenhum achado SIEM/EDR nesta leitura (ou nenhum "
                "export apontado) — declarado, não inventado.")}
{_secao_catalogo(dados["catalogo"])}
{_secao_antes_depois(dados["antes_depois"])}
{_secao_comandos()}
</main>
<footer><strong>Limites honestos</strong><ul>{limites}</ul>
<p>DEXX Agente SOC · @dexx.offsec ✔ · governança: autorização
escrita, escopo, janela, aprovação humana, auditoria hash-chain.</p>
</footer></body></html>
"""


def salvar_dashboard(dados: dict, destino) -> Path:
    destino = Path(destino).expanduser()
    if destino.suffix.lower() not in (".html", ".htm"):
        raise DashboardBlocked("dashboard deve ser arquivo .html")
    destino.parent.mkdir(parents=True, exist_ok=True)
    tmp = destino.with_suffix(destino.suffix + ".tmp")
    tmp.write_text(gerar_dashboard_html(dados), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(destino)
    return destino


def _validar_bind(host: str, porta: int) -> None:
    if host not in HOSTS_LOCAIS:
        raise DashboardBlocked(
            f"host {host!r} recusado: dashboard só em localhost "
            f"({', '.join(sorted(HOSTS_LOCAIS))}) — sem autenticação "
            "além do bind local, expor seria vazar log/alerta")
    if not (0 <= int(porta) <= 65535):
        raise DashboardBlocked(f"porta inválida: {porta}")


def criar_servidor_dashboard(agent, host: str = "127.0.0.1",
                             porta: int = 8765,
                             refresh_segundos: int = 5,
                             **coleta) -> ThreadingHTTPServer:
    """Servidor localhost; cada GET relê as fontes (ao vivo).

    `coleta` = kwargs de coletar_dados_dashboard. Governança é
    validada já na criação (não espera o primeiro acesso).
    """
    _validar_bind(host, porta)
    _exigir_governanca(coleta.get("autorizacao_ref", ""),
                       coleta.get("aprovador", ""))
    if int(refresh_segundos) < 1:
        raise DashboardBlocked("refresh deve ser >= 1 segundo")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # sem ruído no terminal
            pass

        def _responder(self, codigo: int, corpo: str) -> None:
            dados = corpo.encode("utf-8")
            self.send_response(codigo)
            self.send_header("Content-Type",
                             "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(dados)))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; "
                "img-src data:; base-uri 'none'; "
                "form-action 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(dados)

        def do_GET(self):  # noqa: N802 (API do http.server)
            caminho = self.path.split("?", 1)[0]
            if caminho not in ("/", "/index.html"):
                self._responder(
                    404, "<!DOCTYPE html><html lang=\"pt-BR\">"
                    "<meta charset=\"utf-8\"><title>404</title>"
                    "<p>Não encontrado. Dashboard local em /</p>")
                return
            try:
                dados = coletar_dados_dashboard(agent, **coleta)
            except Exception as e:  # erro declarado, servidor vive
                self._responder(
                    500, "<!DOCTYPE html><html lang=\"pt-BR\">"
                    "<meta charset=\"utf-8\">"
                    "<title>Dashboard — erro</title>"
                    "<h1>Erro ao reler as fontes</h1><p>"
                    + _esc(f"{type(e).__name__}: {e}")
                    + "</p><p>Corrija a fonte apontada; nada foi "
                      "inventado.</p>")
                return
            self._responder(200, gerar_dashboard_html(
                dados, refresh_segundos=int(refresh_segundos)))

    servidor = ThreadingHTTPServer((host, int(porta)), Handler)
    servidor.daemon_threads = True
    return servidor


def servir_dashboard(agent, host: str = "127.0.0.1", porta: int = 8765,
                     refresh_segundos: int = 5, **coleta) -> None:
    servidor = criar_servidor_dashboard(
        agent, host=host, porta=porta,
        refresh_segundos=refresh_segundos, **coleta)
    porta_real = servidor.server_address[1]
    print(f"Dashboard SOC local: http://{host}:{porta_real}/ "
          f"(refresh {refresh_segundos}s, relê as fontes a cada "
          "acesso). Só localhost, sem autenticação além do bind "
          "local — não exponha a porta. Ctrl+C para parar.",
          flush=True)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard encerrado (Ctrl+C).")
    finally:
        servidor.server_close()
