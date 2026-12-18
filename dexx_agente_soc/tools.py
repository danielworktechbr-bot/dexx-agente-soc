"""Ferramentas do agente, cada uma com permissão declarada (menor privilégio).

- leitura/análise local: livre
- ação externa (rede): exige aprovação humana explícita registrada
Nenhuma ferramenta escaneia sistema de terceiro; Hunt só consulta perfil
público do próprio usuário/cliente autorizado, e mesmo assim atrás de aprovação.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

@dataclass
class ToolSpec:
    name: str
    permission: str  # "read" | "external"
    description: str

@dataclass
class Finding:
    tool: str
    title: str
    risk: int  # 0-100
    reasons: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    next_steps: list[str] = field(default_factory=list)

TOOLS = {
    "verificador": ToolSpec("verificador", "read",
        "Analisa link/mensagem/Pix suspeito localmente (heurísticas do Verificador de Golpe)."),
    "threat_intel": ToolSpec("threat_intel", "read",
        "Prioriza CVE/alerta com dados fornecidos (KEV/EPSS/CVSS), padrão GlobalSOC."),
    "hunt": ToolSpec("hunt", "external",
        "Consulta pegada pública de username (DEXX Hunt). Rede = aprovação humana."),
}

_ENCURTADORES = {"bit.ly","tinyurl.com","t.co","encurtador.dev","is.gd","cutt.ly"}
_MARCAS = ["nubank","itau","bradesco","santander","caixa","bancodobrasil","pix","gov"]

def verificador(entrada: str) -> Finding:
    reasons, risk = [], 0
    texto = entrada.strip()
    urls = re.findall(r"https?://[^\s]+|www\.[^\s]+", texto)
    for u in urls:
        host = (urlparse(u if "://" in u else "http://"+u).hostname or "").lower()
        if host in _ENCURTADORES:
            risk += 35; reasons.append(f"Link encurtado ({host}) esconde o destino real.")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            risk += 35; reasons.append("Link aponta para IP, não para domínio oficial.")
        for marca in _MARCAS:
            if marca in host and not host.endswith((".com.br", ".gov.br")):
                risk += 25; reasons.append(f"Nome '{marca}' em domínio não oficial: {host}.")
            elif marca in host and host.count(".") >= 2 and marca not in host.split(".")[-3:-1]:
                risk += 20; reasons.append(f"Possível imitação de marca em subdomínio: {host}.")
    baixo = texto.lower()
    for sinal, peso in [("urgente",15),("agora mesmo",15),("não conta",15),
                        ("nao conta",15),("sigilo",10),("pix",10),
                        ("conta bloqueada",20),("clique aqui",15)]:
        if sinal in baixo:
            risk += peso; reasons.append(f"Sinal clássico de golpe na mensagem: '{sinal}'.")
    risk = min(risk, 100)
    if not reasons:
        reasons.append("Nenhum sinal conhecido encontrado — isso não garante que é seguro.")
    return Finding("verificador", "Análise de link/mensagem suspeita", risk, reasons,
        {"entrada_resumo": texto[:160], "urls": urls},
        ["Não clique nem pague pelo link da mensagem.",
         "Confira pelo aplicativo/site oficial digitado por você.",
         "Em dúvida, confirme com a pessoa por outro canal."])

def threat_intel(cve: str, cvss: float = 0.0, epss: float = 0.0, kev: bool = False) -> Finding:
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve.strip(), re.I):
        return Finding("threat_intel", "CVE inválido", 0,
            [f"Identificador fora do padrão CVE: {cve}"], {"cve": cve}, [])
    risk = round(min(100, cvss * 6 + epss * 30 + (25 if kev else 0)))
    reasons = [f"CVSS {cvss:.1f}", f"EPSS {epss:.2f} (probabilidade de exploração)",
               "Está no catálogo KEV (exploração conhecida)." if kev
               else "Sem registro KEV informado."]
    steps = (["Prioridade máxima: aplicar correção/mitigação e caçar sinais de exploração."]
             if kev or risk >= 70 else
             ["Agendar correção na janela normal e monitorar."])
    return Finding("threat_intel", f"Priorização {cve.upper()}", risk, reasons,
        {"cve": cve.upper(), "cvss": cvss, "epss": epss, "kev": kev,
         "fonte": "dados fornecidos pelo operador (padrão GlobalSOC: KEV/EPSS/CVSS)"}, steps)

def hunt_plan(username: str) -> Finding:
    """Plano da consulta Hunt. A consulta de rede em si é ação externa e
    só roda com aprovação registrada (ver orquestrador)."""
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,40}", username):
        return Finding("hunt", "Username inválido", 0,
            ["Username fora do padrão aceito."], {"username": username}, [])
    return Finding("hunt", f"Pegada pública de @{username}", 0,
        ["Consulta planejada aos sites públicos do catálogo DEXX Hunt (773 sites).",
         "Somente perfil público; nenhum dado privado é coletado."],
        {"username": username, "status": "aguardando aprovação para consultar a rede"},
        ["Aprovar explicitamente a consulta externa para executar."])
