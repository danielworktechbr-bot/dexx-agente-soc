"""Frente OffSec autorizada: varredura defensiva sincronizada com Kali Linux.

Regras inegociáveis (aprovadas em 18/12/2026):
- Varredura SOMENTE com autorização escrita, escopo definido, janela de
  execução e aprovação humana registrada antes de cada execução.
  Sem autorização = bloqueio.
- Ferramentas Kali apenas via allowlist de perfis fixos (argv montado pelo
  código, nunca shell, nunca comando livre). Nenhum exploit, nenhuma
  exploração, nenhum bypass, nenhum ataque: coleta para relatório defensivo.
- Dry-run por padrão: mostra o comando exato e exige aprovação. Execução
  real só com flag explícita + autorização registrada + dentro da janela.
- Toda decisão (bloqueio, dry-run, execução) entra na auditoria hash-chain.
"""
from __future__ import annotations
import hashlib, re, shutil, subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .tools import Finding
from .nmap_parser import parse_nmap, avaliar_portas

# Allowlist: perfil -> argv fixo (sem shell). "{alvo}" é o único ponto variável,
# validado e conferido contra o escopo da autorização antes de qualquer uso.
# Apenas descoberta de portas/serviços para inventário defensivo.
ALLOWLIST: dict[str, dict] = {
    "nmap-servicos": {
        "binario": "nmap",
        "argv": ["nmap", "-sT", "-sV", "--version-light", "--top-ports", "100",
                 "--open", "-oN", "-", "{alvo}"],
        "descricao": "Descoberta de portas TCP abertas e versões de serviço "
                     "(top 100) em alvo autorizado — inventário defensivo.",
    },
    "nmap-portas": {
        "binario": "nmap",
        "argv": ["nmap", "-sT", "--top-ports", "100", "--open", "-oN", "-", "{alvo}"],
        "descricao": "Descoberta de portas TCP abertas (top 100), sem sondagem "
                     "de versão, em alvo autorizado.",
    },
}

# Termos que jamais entram num perfil: exploração/ataque fora de escopo por desenho.
_PROIBIDOS = ("--script", "exploit", "msfconsole", "metasploit", "hydra",
              "sqlmap", "nikto", "-A", "--osscan-guess", "brute", "fuzz")

_ALVO_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
                      r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


class OffSecBlocked(Exception):
    """Execução recusada por falta de autorização/escopo/janela/aprovação."""


@dataclass
class Authorization:
    """Autorização escrita de varredura. Sem isto, nada executa."""
    referencia: str            # ex.: contrato/ordem de serviço/e-mail do dono
    autorizante: str           # quem autorizou (dono do sistema)
    escopo: list[str]          # alvos exatos autorizados (host/IP/domínio)
    janela_inicio: datetime    # início da janela permitida (com timezone)
    janela_fim: datetime       # fim da janela permitida (com timezone)
    escrita: bool = True       # autorização precisa ser escrita, não verbal

    def validar(self, alvo: str, agora: datetime) -> list[str]:
        erros = []
        if not self.escrita:
            erros.append("autorização não é escrita")
        if not self.referencia.strip():
            erros.append("sem referência da autorização escrita")
        if not self.autorizante.strip():
            erros.append("sem autorizante identificado")
        if alvo not in self.escopo:
            erros.append(f"alvo '{alvo}' fora do escopo autorizado {self.escopo}")
        if agora.tzinfo is None or self.janela_inicio.tzinfo is None \
                or self.janela_fim.tzinfo is None:
            erros.append("janela/agora sem timezone")
        elif not (self.janela_inicio <= agora <= self.janela_fim):
            erros.append("fora da janela de execução autorizada")
        return erros


def _validar_alvo(alvo: str) -> None:
    if not _ALVO_RE.fullmatch(alvo or "") or alvo.startswith("-"):
        raise OffSecBlocked(f"alvo inválido recusado: {alvo!r}")


def montar_comando(perfil: str, alvo: str) -> list[str]:
    """Monta argv apenas de perfil da allowlist. Comando livre não existe."""
    if perfil not in ALLOWLIST:
        raise OffSecBlocked(
            f"perfil '{perfil}' fora da allowlist {sorted(ALLOWLIST)}")
    _validar_alvo(alvo)
    argv = [alvo if a == "{alvo}" else a for a in ALLOWLIST[perfil]["argv"]]
    if any(p in " ".join(argv) for p in _PROIBIDOS):
        raise OffSecBlocked("perfil contém termo proibido (exploração/ataque)")
    return argv


@dataclass
class ScanPlan:
    perfil: str
    alvo: str
    comando: list[str]
    dry_run: bool
    autorizacao_ref: str
    aprovador: str
    executado: bool = False
    saida_resumo: list[str] = field(default_factory=list)
    codigo_saida: int | None = None
    portas: list[dict] = field(default_factory=list)  # inventário estruturado
    hosts: list[dict] = field(default_factory=list)


class OffSecAgent:
    """Agente OffSec autorizado. Compartilha a auditoria hash-chain do SOC."""

    def __init__(self, audit):
        self.audit = audit

    def planejar(self, perfil: str, alvo: str,
                 autorizacao: Authorization | None,
                 aprovador: str | None,
                 executar: bool = False,
                 agora: datetime | None = None) -> ScanPlan:
        """Valida tudo e devolve o plano. Dry-run é o padrão.

        Bloqueia (OffSecBlocked) se faltar autorização escrita, escopo,
        janela válida ou aprovação humana registrada — inclusive no dry-run,
        para o plano já nascer dentro das regras.
        """
        agora = agora or datetime.now(timezone.utc)
        comando = montar_comando(perfil, alvo)  # allowlist + alvo válido
        if autorizacao is None:
            self.audit.append("offsec_blocked",
                              {"perfil": perfil, "alvo": alvo,
                               "motivo": "sem autorização escrita"})
            raise OffSecBlocked(
                "varredura sem autorização escrita é proibida — bloqueado")
        erros = autorizacao.validar(alvo, agora)
        if erros:
            self.audit.append("offsec_blocked",
                              {"perfil": perfil, "alvo": alvo,
                               "motivo": "; ".join(erros),
                               "autorizacao_ref": autorizacao.referencia})
            raise OffSecBlocked("autorização inválida: " + "; ".join(erros))
        if not aprovador or not aprovador.strip():
            self.audit.append("offsec_blocked",
                              {"perfil": perfil, "alvo": alvo,
                               "motivo": "sem aprovação humana registrada"})
            raise OffSecBlocked(
                "aprovação humana registrada é obrigatória antes da execução")
        plano = ScanPlan(perfil, alvo, comando, dry_run=not executar,
                         autorizacao_ref=autorizacao.referencia,
                         aprovador=aprovador)
        self.audit.append("offsec_plan",
                          {"perfil": perfil, "alvo": alvo,
                           "comando": comando, "dry_run": plano.dry_run,
                           "autorizacao_ref": autorizacao.referencia,
                           "autorizante": autorizacao.autorizante,
                           "aprovador": aprovador})
        return plano

    def executar(self, plano: ScanPlan, runner=None) -> Finding:
        """Executa o plano — só se ele foi criado com executar=True.

        runner injetável para testes (nenhuma varredura real em teste).
        """
        if plano.dry_run:
            self.audit.append("offsec_dry_run",
                              {"perfil": plano.perfil, "alvo": plano.alvo,
                               "comando": plano.comando})
            return Finding(
                "offsec", f"Varredura autorizada (dry-run) — {plano.alvo}", 0,
                ["Dry-run: nenhum pacote foi enviado.",
                 f"Comando exato que rodaria no Kali: {' '.join(plano.comando)}",
                 f"Autorização: {plano.autorizacao_ref} · "
                 f"Aprovação humana: {plano.aprovador}"],
                {"perfil": plano.perfil, "alvo": plano.alvo,
                 "comando": plano.comando, "dry_run": True,
                 "autorizacao_ref": plano.autorizacao_ref},
                ["Revisar comando/escopo/janela e só então executar com a "
                 "flag explícita de execução."])
        binario = ALLOWLIST[plano.perfil]["binario"]
        if runner is None and shutil.which(binario) is None:
            raise OffSecBlocked(
                f"'{binario}' não encontrado — sincronize com o Kali Linux "
                "(instale/aponte o ambiente Kali) antes de executar")
        run = runner or (lambda argv: subprocess.run(
            argv, capture_output=True, text=True, timeout=600, shell=False))
        proc = run(plano.comando)
        saida = getattr(proc, "stdout", "") or ""
        plano.executado = True
        plano.codigo_saida = getattr(proc, "returncode", None)
        estruturado = parse_nmap(saida)
        plano.portas = estruturado["portas_abertas"][:100]
        plano.hosts = estruturado["hosts"]
        plano.saida_resumo = [
            f"{x['porta']}/{x['protocolo']} open {x['servico']}"
            + (f" {x['versao']}" if x["versao"] else "")
            + f" (risco {x['risco']}/100)" for x in plano.portas][:50]
        risco, motivos, alertas = avaliar_portas(plano.portas)
        self.audit.append("offsec_run",
                          {"perfil": plano.perfil, "alvo": plano.alvo,
                           "comando": plano.comando,
                           "autorizacao_ref": plano.autorizacao_ref,
                           "aprovador": plano.aprovador,
                           "codigo_saida": plano.codigo_saida,
                           "saida_sha256": hashlib.sha256(
                               saida.encode()).hexdigest(),
                           "portas_abertas": plano.saida_resumo,
                           "portas_estruturadas": plano.portas,
                           "risco": risco,
                           "alertas": [a["mensagem"] for a in alertas]})
        return Finding(
            "offsec", f"Varredura autorizada — {plano.alvo}", risco,
            [f"{len(plano.portas)} porta(s) aberta(s) no escopo autorizado "
             "(coleta defensiva, sem exploração)."] + motivos
            + [f"ALERTA {a['nivel']}: {a['mensagem']}" for a in alertas],
            {"perfil": plano.perfil, "alvo": plano.alvo,
             "comando": plano.comando, "dry_run": False,
             "autorizacao_ref": plano.autorizacao_ref,
             "codigo_saida": plano.codigo_saida,
             "portas": plano.portas, "hosts": plano.hosts,
             "alertas": alertas},
            ["Confrontar portas/serviços com o inventário esperado.",
             "Fechar ou proteger o que não deveria estar exposto "
             "(priorizar alertas de porta sensível).",
             "Repetir após correção, dentro de nova janela autorizada "
             "— o antes/depois mostra o que fechou."])

def autorizacao_janela_automatica(referencia: str, autorizante: str,
                                  escopo: list[str],
                                  agora: datetime | None = None) -> Authorization:
    """Autorização escrita com janela automática: agora-5min até agora+2h.

    A janela é calculada, mas referência/autorizante/escopo continuam
    obrigatórios e validados em planejar() — janela automática não
    substitui autorização escrita.
    """
    from datetime import timedelta
    agora = agora or datetime.now().astimezone()
    if agora.tzinfo is None:
        agora = agora.astimezone()
    return Authorization(referencia=referencia, autorizante=autorizante,
                         escopo=list(escopo),
                         janela_inicio=agora - timedelta(minutes=5),
                         janela_fim=agora + timedelta(hours=2), escrita=True)
