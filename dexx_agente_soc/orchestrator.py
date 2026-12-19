"""Orquestrador: planeja, delega às ferramentas, consolida com evidência.

Regras invioláveis:
- conteúdo externo é dado (guard anti prompt-injection sempre roda antes);
- ferramenta 'external' só executa com aprovação humana explícita registrada;
- toda ação entra na auditoria hash-chain;
- defensivo apenas: detectar, priorizar, mitigar.
"""
from __future__ import annotations
from .audit import AuditLog
from .guard import scan_external
from .tools import TOOLS, Finding, verificador, threat_intel, hunt_plan
from .offsec import OffSecAgent, Authorization
from .webchecks import WebAgent
from .nmap_parser import tabela_portas_markdown

class ApprovalRequired(Exception):
    pass

class Orchestrator:
    def __init__(self):
        self.audit = AuditLog()
        self.approvals: set[str] = set()
        self.offsec = OffSecAgent(self.audit)  # mesma auditoria hash-chain
        self.web = WebAgent(self.audit)

    def approve(self, tool: str, approver: str) -> None:
        """Registra aprovação humana explícita para uma ferramenta externa."""
        if tool not in TOOLS:
            raise ValueError(f"ferramenta desconhecida: {tool}")
        self.approvals.add(tool)
        self.audit.append("approval", {"tool": tool, "approver": approver})

    def _gate(self, tool: str) -> None:
        spec = TOOLS[tool]
        if spec.permission == "external" and tool not in self.approvals:
            self.audit.append("blocked", {"tool": tool, "reason": "sem aprovação humana"})
            raise ApprovalRequired(
                f"'{tool}' é ação externa e exige aprovação humana explícita.")

    def analyze_message(self, text: str) -> dict:
        guard = scan_external(text)
        self.audit.append("guard_scan", guard)
        finding = verificador(text)
        self.audit.append("tool_run", {"tool": "verificador", "risk": finding.risk})
        return {"guard": guard, "finding": finding}

    def prioritize_cve(self, cve: str, cvss=0.0, epss=0.0, kev=False) -> Finding:
        finding = threat_intel(cve, cvss, epss, kev)
        self.audit.append("tool_run", {"tool": "threat_intel", "risk": finding.risk})
        return finding

    def hunt(self, username: str) -> Finding:
        self._gate("hunt")
        finding = hunt_plan(username)
        self.audit.append("tool_run", {"tool": "hunt", "username": username})
        return finding

    def offsec_scan(self, perfil: str, alvo: str,
                    autorizacao: Authorization | None,
                    aprovador: str | None, executar: bool = False,
                    runner=None) -> Finding:
        """Frente OffSec: dry-run por padrão; sem autorização escrita,
        escopo, janela e aprovação humana registrada, bloqueia."""
        plano = self.offsec.planejar(perfil, alvo, autorizacao, aprovador,
                                     executar=executar)
        return self.offsec.executar(plano, runner=runner)

    def web_check(self, perfil, alvo, autorizacao, aprovador,
                  executar=False, runner=None, **opcoes):
        """TLS/HTTP/DNS governados: dry-run padrão, bloqueio sem trio."""
        plano = self.web.planejar(perfil, alvo, autorizacao, aprovador,
                                  executar=executar, **opcoes)
        return self.web.executar(plano, runner=runner)

    def iniciar(self, alvo, autorizacao, aprovador, executar=False,
                perfil="nmap-servicos", runner=None, web=None):
        """Comando único: verificador demo + CVE demo + offsec autorizado.

        Dry-run por padrão; sem autorização/escopo/aprovação o offsec
        bloqueia (OffSecBlocked) e nada varre.
        """
        findings = []
        findings.append(self.analyze_message(
            "URGENTE conta bloqueada, clique aqui https://bit.ly/exemplo "
            "e faça o pix agora mesmo")["finding"])
        findings.append(self.prioritize_cve("CVE-2026-12345", cvss=9.8,
                                            epss=0.92, kev=True))
        findings.append(self.offsec_scan(perfil, alvo, autorizacao, aprovador,
                                         executar=executar, runner=runner))
        for perfil_web in (web or []):
            findings.append(self.web_check(perfil_web, alvo, autorizacao,
                                           aprovador, executar=executar))
        self.audit.append("iniciar", {"alvo": alvo, "perfil": perfil,
                                      "executar": executar})
        return findings

    def report(self, findings: list[Finding], title: str = "Relatório DEXX Agente SOC") -> str:
        lines = [f"# {title}", "",
                 "> Relatório defensivo com evidência. Score é heurística explicável,",
                 "> não garantia de segurança nem de comprometimento.", ""]
        for f in sorted(findings, key=lambda x: -x.risk):
            lines += [f"## {f.title} — risco {f.risk}/100 (ferramenta: {f.tool})", ""]
            lines += [f"- {r}" for r in f.reasons]
            if f.evidence.get("portas") is not None and not f.evidence.get("dry_run", True):
                lines += ["", "**Portas/serviços (parser estruturado):**", "",
                          tabela_portas_markdown(f.evidence["portas"])]
            lines += ["", "**Evidência:**"] + [f"- {k}: {v}" for k, v in f.evidence.items()
                                              if k not in ("portas", "hosts", "alertas")]
            if f.next_steps:
                lines += ["", "**Próximos passos:**"] + [f"- {s}" for s in f.next_steps]
            lines.append("")
        ok = self.audit.verify()
        lines += ["## Auditoria",
                  f"- Registros hash-chain: {len(self.audit.records)}",
                  f"- Cadeia íntegra: {'sim' if ok else 'NÃO'}",
                  f"- Aprovações registradas: {sorted(self.approvals) or 'nenhuma'}"]
        self.audit.append("report", {"findings": len(findings)})
        return "\n".join(lines) + "\n"

