"""Autonomia governada: agenda, coleta, compara antes/depois e reporta.

O agente trabalha sozinho DENTRO do plano aprovado (alvos, perfis, escopo,
autorização escrita, aprovador). Freio humano: alvo ou perfil NOVO em
relação ao plano/memória do cliente não entra na rodada sem confirmação
explícita (--confirmar-novos) — ação externa nova espera aprovação.
Dry-run por padrão; execução real só com --executar no plano aprovado.
Toda rodada entra na auditoria hash-chain e no registro local de rodadas.
"""
from __future__ import annotations
import json, os, re, shlex, tempfile
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from .offsec import ALLOWLIST, OffSecBlocked, autorizacao_janela_automatica
from .webchecks import PERFIS_WEB
from .nmap_parser import comparar_portas, tabela_portas_markdown

PERFIS_AUTONOMOS = sorted(set(ALLOWLIST) | set(PERFIS_WEB))
_DIAS = {"seg": 1, "ter": 2, "qua": 3, "qui": 4, "sex": 5, "sab": 6, "dom": 0}


class AutonomoBlocked(Exception):
    """Plano inválido ou ação externa nova sem aprovação — nada executa."""


@dataclass
class PlanoAutonomo:
    cliente: str
    alvos: list[str]
    perfis: list[str]
    autorizacao_ref: str
    autorizante: str
    escopo: list[str]
    aprovador: str
    frequencia: str = "diaria"          # diaria | semanal
    hora: str = "03:00"                 # HH:MM local
    dia_semana: str = "seg"             # p/ semanal
    executar: bool = False              # dry-run por padrão
    seletor_dkim: str = "default"
    logs: list[str] = field(default_factory=list)   # arquivos/pastas locais
    siem_edr: list[str] = field(default_factory=list)  # exports SIEM/EDR locais
    globalsoc_ao_vivo: bool = False     # consulta API local do operador
    globalsoc_url: str = ""             # vazio = DEXX_GLOBALSOC_URL/padrão

    def validar(self) -> list[str]:
        erros = []
        if not self.cliente.strip():
            erros.append("sem nome do cliente")
        if not self.alvos:
            erros.append("sem alvos no plano")
        if not self.perfis:
            erros.append("sem perfis no plano")
        for p in self.perfis:
            if p not in PERFIS_AUTONOMOS:
                erros.append(f"perfil '{p}' fora da allowlist {PERFIS_AUTONOMOS}")
        for a in self.alvos:
            if a not in self.escopo:
                erros.append(f"alvo '{a}' fora do escopo autorizado {self.escopo}")
        if not self.autorizacao_ref.strip():
            erros.append("sem referência da autorização escrita")
        if not self.autorizante.strip():
            erros.append("sem autorizante identificado")
        if not self.aprovador.strip():
            erros.append("sem aprovador humano registrado")
        if self.frequencia not in ("diaria", "semanal"):
            erros.append("frequência deve ser diaria ou semanal")
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", self.hora or ""):
            erros.append("hora deve ser HH:MM (00:00–23:59)")
        if self.frequencia == "semanal" and self.dia_semana not in _DIAS:
            erros.append(f"dia_semana deve ser um de {sorted(_DIAS)}")
        if any(not str(x).strip() for x in self.logs):
            erros.append("caminho de log vazio no plano")
        if any(not str(x).strip() for x in self.siem_edr):
            erros.append("caminho de export SIEM/EDR vazio no plano")
        if self.globalsoc_url and not re.match(
                r"https?://[^/@\s]+", self.globalsoc_url):
            erros.append("globalsoc_url deve ser http(s)://host[:porta] "
                         "sem credencial embutida")
        return erros

    def comando_rodada(self, python: str = "python3") -> list[str]:
        argv = [python, "-m", "dexx_agente_soc", "autonomo", "--agora",
                "--cliente", self.cliente,
                "--alvos", ",".join(self.alvos),
                "--perfis", ",".join(self.perfis),
                "--autorizacao-ref", self.autorizacao_ref,
                "--autorizante", self.autorizante,
                "--escopo", ",".join(self.escopo),
                "--aprovar", self.aprovador,
                "--frequencia", self.frequencia, "--hora", self.hora,
                "--dia-semana", self.dia_semana,
                "--seletor-dkim", self.seletor_dkim]
        if self.executar:
            argv.append("--executar")
        if self.logs:
            argv += ["--logs", ",".join(self.logs)]
        if self.siem_edr:
            argv += ["--siem-edr", ",".join(self.siem_edr)]
        if self.globalsoc_ao_vivo:
            argv.append("--globalsoc-ao-vivo")
        if self.globalsoc_url:
            argv += ["--globalsoc-url", self.globalsoc_url]
        return argv


def gerar_cron(plano: PlanoAutonomo, python: str = "python3",
               diretorio: str = "~/dexx-agente-soc") -> str:
    """Linha de crontab (Kali/Linux). Não instala nada: o humano cola."""
    erros = plano.validar()
    if erros:
        raise AutonomoBlocked("plano inválido: " + "; ".join(erros))
    hh, mm = plano.hora.split(":")
    dow = "*" if plano.frequencia == "diaria" else str(_DIAS[plano.dia_semana])
    cmd = " ".join(shlex.quote(a) for a in plano.comando_rodada(python))
    return (f"{int(mm)} {int(hh)} * * {dow} cd {diretorio} && {cmd} "
            f">> ~/.dexx-agente-soc/autonomo.log 2>&1")


def gerar_systemd(plano: PlanoAutonomo, python: str = "/usr/bin/python3",
                  diretorio: str = "%h/dexx-agente-soc") -> dict:
    """Units .service + .timer (systemd --user). Não instala: humano revisa."""
    erros = plano.validar()
    if erros:
        raise AutonomoBlocked("plano inválido: " + "; ".join(erros))
    cmd = " ".join(shlex.quote(a) for a in plano.comando_rodada(python))
    quando = (f"*-*-* {plano.hora}:00" if plano.frequencia == "diaria" else
              f"{ {'seg':'Mon','ter':'Tue','qua':'Wed','qui':'Thu','sex':'Fri','sab':'Sat','dom':'Sun'}[plano.dia_semana] } *-*-* {plano.hora}:00")
    service = ("[Unit]\nDescription=DEXX Agente SOC autonomo governado\n\n"
               "[Service]\nType=oneshot\n"
               f"WorkingDirectory={diretorio}\nExecStart={cmd}\n")
    timer = ("[Unit]\nDescription=Agenda DEXX Agente SOC\n\n[Timer]\n"
             f"OnCalendar={quando}\nPersistent=true\n\n"
             "[Install]\nWantedBy=timers.target\n")
    return {"dexx-agente-soc.service": service,
            "dexx-agente-soc.timer": timer}


def gerar_schtasks(plano: PlanoAutonomo, python: str = "py") -> str:
    """Comando schtasks do Windows (Agendador de Tarefas). Não executa."""
    erros = plano.validar()
    if erros:
        raise AutonomoBlocked("plano inválido: " + "; ".join(erros))
    cmd = " ".join(f'"{a}"' if " " in a else a
                   for a in plano.comando_rodada(python))
    freq = "DAILY" if plano.frequencia == "diaria" else "WEEKLY"
    extra = "" if freq == "DAILY" else f" /D {plano.dia_semana.upper()[:3]}"
    return (f'schtasks /Create /TN "DEXX Agente SOC" /SC {freq}{extra} '
            f'/ST {plano.hora} /TR "{cmd}"')


class RegistroRodadas:
    """Histórico local das rodadas (JSON atômico, permissão 0600)."""

    def __init__(self, caminho):
        self.caminho = Path(caminho)

    def carregar(self) -> dict:
        if not self.caminho.exists():
            return {"rodadas": []}
        try:
            dados = json.loads(self.caminho.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {"rodadas": []}
        return dados if isinstance(dados, dict) and "rodadas" in dados \
            else {"rodadas": []}

    def ultima(self, cliente: str | None = None) -> dict | None:
        rodadas = self.carregar()["rodadas"]
        if cliente:
            rodadas = [r for r in rodadas if r.get("cliente") == cliente]
        return rodadas[-1] if rodadas else None

    def registrar(self, rodada: dict) -> None:
        dados = self.carregar()
        dados["rodadas"].append(rodada)
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.caminho.parent),
                                   prefix=".rodadas-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(dados, f, ensure_ascii=False, indent=1)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.caminho)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def _item(finding) -> dict:
    return {"chave": f"{finding.evidence.get('alvo','?')}|"
                     f"{finding.evidence.get('perfil', finding.tool)}",
            "alvo": finding.evidence.get("alvo"),
            "perfil": finding.evidence.get("perfil", finding.tool),
            "titulo": finding.title, "risco": finding.risk,
            "sinais": list(finding.reasons),
            "portas": list(finding.evidence.get("portas") or []),
            "alertas": [a for a in (finding.evidence.get("alertas") or [])
                        if isinstance(a, dict)],
            "dry_run": bool(finding.evidence.get("dry_run", False))}


def comparar_rodadas(anterior: dict | None, atual: dict) -> dict:
    """Antes/depois: itens novos, resolvidos, risco e sinais que mudaram."""
    if not anterior:
        alertas = [{"nivel": a.get("nivel", "ATENÇÃO"), "chave": i["chave"],
                    "mensagem": a["mensagem"]}
                   for i in atual["itens"] for a in i.get("alertas", [])]
        return {"primeira_rodada": True, "novos": [i["chave"] for i in atual["itens"]],
                "resolvidos": [], "mudancas": [], "alertas": alertas,
                "resumo": "Primeira rodada registrada; sem base anterior "
                          "para comparar."
                          + (f" {len(alertas)} alerta(s) de exposição."
                             if alertas else "")}
    antes = {i["chave"]: i for i in anterior["itens"]}
    agora = {i["chave"]: i for i in atual["itens"]}
    novos = sorted(set(agora) - set(antes))
    resolvidos = sorted(set(antes) - set(agora))
    mudancas = []
    for chave in sorted(set(antes) & set(agora)):
        a, b = antes[chave], agora[chave]
        sinais_novos = [s for s in b["sinais"] if s not in a["sinais"]]
        sinais_saidos = [s for s in a["sinais"] if s not in b["sinais"]]
        if a["risco"] != b["risco"] or sinais_novos or sinais_saidos:
            mudancas.append({"chave": chave, "risco_antes": a["risco"],
                             "risco_agora": b["risco"],
                             "sinais_novos": sinais_novos,
                             "sinais_resolvidos": sinais_saidos})
    # Alertas de mudança de risco + antes/depois de portas (estruturado).
    alertas = []
    for chave in sorted(set(antes) & set(agora)):
        a, b = antes[chave], agora[chave]
        delta = b["risco"] - a["risco"]
        if delta >= 20 or (a["risco"] < 70 <= b["risco"]):
            alertas.append({"nivel": "ALTO", "chave": chave,
                            "mensagem": f"Risco SUBIU forte em {chave}: "
                                        f"{a['risco']} → {b['risco']}/100 "
                                        f"(+{delta}). Investigar antes da "
                                        "próxima rodada."})
        elif delta > 0:
            alertas.append({"nivel": "ATENÇÃO", "chave": chave,
                            "mensagem": f"Risco subiu em {chave}: "
                                        f"{a['risco']} → {b['risco']}/100 "
                                        f"(+{delta})."})
        elif delta <= -20:
            alertas.append({"nivel": "POSITIVO", "chave": chave,
                            "mensagem": f"Risco caiu forte em {chave}: "
                                        f"{a['risco']} → {b['risco']}/100 "
                                        f"({delta}) — correção funcionou."})
        if a.get("portas") is not None and b.get("portas") is not None \
                and (a.get("portas") or b.get("portas")):
            for al in comparar_portas(a.get("portas", []),
                                      b.get("portas", []))["alertas"]:
                alertas.append({"nivel": al["nivel"], "chave": chave,
                                "mensagem": al["mensagem"]})
    for chave in novos:
        if agora[chave]["risco"] >= 70:
            alertas.append({"nivel": "ALTO", "chave": chave,
                            "mensagem": f"Item novo já em risco alto: "
                                        f"{chave} {agora[chave]['risco']}/100."})
    ordem = {"ALTO": 0, "ATENÇÃO": 1, "POSITIVO": 2}
    alertas.sort(key=lambda al: ordem.get(al["nivel"], 3))
    if not (novos or resolvidos or mudancas):
        resumo = "Sem mudança desde a rodada anterior."
    else:
        resumo = (f"{len(novos)} item(ns) novo(s), {len(resolvidos)} "
                  f"resolvido(s)/ausente(s), {len(mudancas)} com mudança "
                  "de risco ou sinal.")
    altos = sum(1 for a in alertas if a["nivel"] == "ALTO")
    if alertas:
        resumo += (f" {len(alertas)} alerta(s) de mudança"
                   + (f", {altos} ALTO(S)" if altos else "") + ".")
    return {"primeira_rodada": False, "novos": novos,
            "resolvidos": resolvidos, "mudancas": mudancas,
            "alertas": alertas, "resumo": resumo}


def novidades_do_plano(plano: PlanoAutonomo, anterior: dict | None,
                       memoria: dict | None = None) -> dict:
    """Alvos/perfis fora do que já foi aprovado (memória ou última rodada)."""
    aprovados_alvos, aprovados_perfis = set(), set()
    if memoria:
        aprovados_alvos |= set(memoria.get("alvos_aprovados", []))
        aprovados_perfis |= set(memoria.get("perfis_aprovados", []))
    if anterior:
        aprovados_alvos |= set(anterior.get("plano", {}).get("alvos", []))
        aprovados_perfis |= set(anterior.get("plano", {}).get("perfis", []))
    if not aprovados_alvos and not aprovados_perfis:
        return {"alvos_novos": [], "perfis_novos": []}  # plano inicial aprovado
    return {"alvos_novos": sorted(set(plano.alvos) - aprovados_alvos),
            "perfis_novos": sorted(set(plano.perfis) - aprovados_perfis)}


def executar_rodada(agent, plano: PlanoAutonomo, registro: RegistroRodadas,
                    confirmar_novos: bool = False, memoria: dict | None = None,
                    runner_offsec=None, runner_web=None,
                    agora: datetime | None = None,
                    extras: list | None = None) -> dict:
    """Uma rodada autônoma governada. Dry-run salvo plano.executar.

    Freio humano: alvo/perfil novo vs memória/rodada anterior bloqueia a
    rodada inteira sem confirmar_novos — nada coleta pela metade.
    """
    erros = plano.validar()
    if erros:
        agent.audit.append("autonomo_blocked",
                           {"cliente": plano.cliente, "motivo": "; ".join(erros)})
        raise AutonomoBlocked("plano inválido: " + "; ".join(erros))
    anterior = registro.ultima(plano.cliente)
    novos = novidades_do_plano(plano, anterior, memoria)
    if (novos["alvos_novos"] or novos["perfis_novos"]) and not confirmar_novos:
        agent.audit.append("autonomo_blocked",
                           {"cliente": plano.cliente,
                            "motivo": "ação externa nova sem aprovação",
                            **novos})
        raise AutonomoBlocked(
            "freio humano: alvo/perfil novo fora do plano aprovado "
            f"{novos} — aprove explicitamente (--confirmar-novos) antes "
            "de coletar")
    auth = autorizacao_janela_automatica(plano.autorizacao_ref,
                                         plano.autorizante, plano.escopo,
                                         agora=agora)
    findings = []
    for alvo in plano.alvos:
        for perfil in plano.perfis:
            if perfil in ALLOWLIST:
                findings.append(agent.offsec_scan(
                    perfil, alvo, auth, plano.aprovador,
                    executar=plano.executar, runner=runner_offsec))
            else:
                opcoes = {"seletor": plano.seletor_dkim} \
                    if perfil == "dns" else {}
                findings.append(agent.web_check(
                    perfil, alvo, auth, plano.aprovador,
                    executar=plano.executar, runner=runner_web, **opcoes))
    # extras = findings já coletados sob governança (logs locais lidos,
    # GlobalSOC ao vivo consultado): entram na rodada p/ antes/depois.
    findings = findings + list(extras or [])
    rodada = {"cliente": plano.cliente,
              "ts": (agora or datetime.now(timezone.utc)).isoformat(),
              "dry_run": not plano.executar,
              "plano": asdict(plano),
              "itens": [_item(f) for f in findings]}
    comparacao = comparar_rodadas(anterior, rodada)
    rodada["comparacao"] = comparacao
    agent.audit.append("autonomo_rodada",
                       {"cliente": plano.cliente, "dry_run": rodada["dry_run"],
                        "itens": len(findings),
                        "risco_max": max((f.risk for f in findings), default=0),
                        "comparacao": comparacao["resumo"],
                        "alertas_mudanca": comparacao.get("alertas", []),
                        "autorizacao_ref": plano.autorizacao_ref,
                        "aprovador": plano.aprovador})
    rodada["auditoria"] = {"registros": len(agent.audit.records),
                           "cadeia_integra": agent.audit.verify(),
                           "ultimo_hash": agent.audit.records[-1]["hash"]
                           if agent.audit.records else None}
    registro.registrar(rodada)
    return {"rodada": rodada, "findings": findings,
            "comparacao": comparacao, "anterior": anterior}


def resumo_rodada(resultado: dict) -> str:
    """Resumo curto pt-BR para voz/texto."""
    rodada, comp = resultado["rodada"], resultado["comparacao"]
    risco = max((i["risco"] for i in rodada["itens"]), default=0)
    modo = "dry-run, nenhum pacote" if rodada["dry_run"] else "coleta real"
    alertas = comp.get("alertas", [])
    altos = [a for a in alertas if a["nivel"] == "ALTO"]
    altos_itens = [i for i in rodada["itens"] if i["risco"] >= 70]
    extra = ""
    if altos:
        extra += (f" Atenção: {len(altos)} alerta(s) alto(s) de "
                  "mudança — ver relatório.")
    if altos_itens:
        extra += (f" {len(altos_itens)} item(ns) em risco alto "
                  "(70+) nesta rodada, incluindo logs/GlobalSOC "
                  "quando configurados.")
    return (f"Rodada autônoma de {rodada['cliente']} concluída em {modo}. "
            f"{len(rodada['itens'])} checagem(ns), risco máximo {risco} de "
            f"100. {comp['resumo']}{extra}")


def relatorio_rodada(agent, resultado: dict, extras: list | None = None) -> str:
    rodada, comp = resultado["rodada"], resultado["comparacao"]
    linhas = [f"# Rodada autônoma governada — {rodada['cliente']}", "",
              f"- Quando: {rodada['ts']}",
              f"- Modo: {'dry-run (nenhuma varredura; logs locais/GlobalSOC configurado são leitura à parte)' if rodada['dry_run'] else 'coleta real autorizada'}",
              f"- Autorização: {rodada['plano']['autorizacao_ref']} · "
              f"autorizante: {rodada['plano']['autorizante']} · "
              f"aprovador: {rodada['plano']['aprovador']}",
              f"- Alvos: {', '.join(rodada['plano']['alvos'])} · "
              f"perfis: {', '.join(rodada['plano']['perfis'])}", "",
              "## Antes/depois", "", f"- {comp['resumo']}", ""]
    anterior = resultado.get("anterior")
    antes_itens = {i["chave"]: i for i in anterior["itens"]} if anterior else {}
    agora_itens = {i["chave"]: i for i in rodada["itens"]}
    def _icone(r):
        return "🔴" if r >= 70 else "🟠" if r >= 40 else "🟢"
    linhas += ["| Checagem | Antes | Agora | Δ risco | Estado |",
               "|---|---|---|---|---|"]
    for chave in sorted(set(antes_itens) | set(agora_itens)):
        a, b = antes_itens.get(chave), agora_itens.get(chave)
        if a and b:
            delta = b["risco"] - a["risco"]
            estado = ("🔴 piorou" if delta > 0 else
                      "🟢 melhorou" if delta < 0 else "⚪ igual")
            linhas.append(f"| {chave} | {_icone(a['risco'])} {a['risco']}/100 "
                          f"| {_icone(b['risco'])} {b['risco']}/100 "
                          f"| {delta:+d} | {estado} |")
        elif b:
            linhas.append(f"| {chave} | — | {_icone(b['risco'])} "
                          f"{b['risco']}/100 | — | 🆕 novo |")
        else:
            linhas.append(f"| {chave} | {_icone(a['risco'])} {a['risco']}/100 "
                          f"| — | — | ✅ resolvido/ausente |")
    linhas.append("")
    alertas = comp.get("alertas", [])
    linhas += ["## Alertas de mudança", ""]
    if alertas:
        icone_nivel = {"ALTO": "🔴", "ATENÇÃO": "🟠", "POSITIVO": "🟢"}
        for al in alertas:
            linhas.append(f"- {icone_nivel.get(al['nivel'], '⚪')} "
                          f"**{al['nivel']}** ({al['chave']}): {al['mensagem']}")
    else:
        linhas.append("- Nenhum alerta de mudança nesta rodada.")
    linhas.append("")
    for chave in comp["novos"]:
        linhas.append(f"- NOVO: {chave}")
    for chave in comp["resolvidos"]:
        linhas.append(f"- RESOLVIDO/AUSENTE: {chave}")
    for m in comp["mudancas"]:
        linhas.append(f"- MUDOU {m['chave']}: risco {m['risco_antes']} → "
                      f"{m['risco_agora']}")
        linhas += [f"  - sinal novo: {s}" for s in m["sinais_novos"]]
        linhas += [f"  - sinal resolvido: {s}" for s in m["sinais_resolvidos"]]
    linhas += ["", "## Checagens", ""]
    for f in sorted(resultado["findings"] + (extras or []),
                    key=lambda x: -x.risk):
        linhas += [f"### {f.title} — risco {f.risk}/100 ({f.tool})", ""]
        linhas += [f"- {r}" for r in f.reasons]
        if f.evidence.get("portas") is not None and not f.evidence.get("dry_run", True):
            linhas += ["", "**Portas/serviços (parser estruturado):**", "",
                       tabela_portas_markdown(f.evidence["portas"])]
        linhas += ["", "**Evidência:**"] + \
                  [f"- {k}: {v}" for k, v in f.evidence.items()
                   if k not in ("dados", "portas", "hosts", "alertas")]
        if f.next_steps:
            linhas += ["", "**Próximos passos:**"] + \
                      [f"- {s}" for s in f.next_steps]
        linhas.append("")
    ok = agent.audit.verify()
    linhas += ["## Auditoria hash-chain", "",
               f"- Registros: {len(agent.audit.records)}",
               f"- Cadeia íntegra: {'sim' if ok else 'NÃO'}",
               f"- Último hash: {agent.audit.records[-1]['hash'] if agent.audit.records else '—'}",
               "", "> Score é heurística explicável, não garantia de "
               "segurança nem de comprometimento."]
    return "\n".join(linhas) + "\n"
