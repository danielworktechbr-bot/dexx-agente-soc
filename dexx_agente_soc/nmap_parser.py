"""Parser estruturado da saída normal (-oN) do nmap + risco explicável.

Transforma linhas soltas ("22/tcp open ssh OpenSSH 9.6") em inventário
defensivo estruturado: host, porta, protocolo, estado, serviço, versão
como reportada (nunca inventada), risco por porta com motivo em pt-BR e
recomendação. Também compara duas coletas (antes/depois) e gera alertas
de mudança: porta nova, porta sensível nova, versão que mudou, porta
fechada (positivo). Nenhuma rede é acessada aqui — só texto já coletado
em varredura autorizada ou arquivo local do operador.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field, asdict

_HOST_RE = re.compile(r"^Nmap scan report for (.+)$")
_HOST_IP_RE = re.compile(r"^(?P<nome>\S+) \((?P<ip>[0-9a-fA-F.:]+)\)$")
_UP_RE = re.compile(r"^Host is up(?: \((?P<lat>[^)]+)\))?")
_NOT_SHOWN_RE = re.compile(r"^Not shown: (.+)$")
_PORTA_RE = re.compile(
    r"^(?P<porta>\d{1,5})/(?P<proto>tcp|udp|sctp)\s+"
    r"(?P<estado>open\|filtered|closed\|filtered|open|closed|filtered|"
    r"unfiltered)\s+(?P<servico>\S+)(?:\s+(?P<versao>.*\S))?\s*$")
_MAC_RE = re.compile(r"^MAC Address: (\S+)(?: \((.+)\))?")
_SERVICE_INFO_RE = re.compile(r"^Service Info: (.+)$")

# Risco base por porta/serviço exposto (heurística defensiva explicável).
# (risco, sinal, recomendação) — serviço sensível exposto = prioridade.
_SENSIVEIS: dict[int, tuple[int, str, str]] = {
    21: (75, "FTP exposto: credencial e arquivo trafegam sem criptografia",
         "Desativar FTP ou migrar para SFTP/FTPS e restringir por IP"),
    23: (90, "Telnet exposto: login e comandos em texto puro",
         "Desativar Telnet e usar SSH com chave"),
    25: (45, "SMTP exposto: superfície para spam/phishing se mal configurado",
         "Confirmar relay fechado, SPF/DKIM/DMARC e autenticação"),
    53: (50, "DNS exposto: risco de amplificação/transferência de zona",
         "Fechar recursão pública e AXFR; restringir por origem"),
    69: (70, "TFTP exposto: transferência sem autenticação",
         "Desativar ou restringir à rede de gerência"),
    80: (35, "HTTP exposto sem TLS nesta porta",
         "Redirecionar para HTTPS e aplicar cabeçalhos de segurança"),
    110: (60, "POP3 exposto: e-mail/credencial podem trafegar sem TLS",
         "Exigir POP3S (995) ou desativar POP3"),
    111: (65, "RPCbind exposto: enumeração de serviços RPC",
         "Restringir por firewall à rede interna"),
    135: (65, "MS-RPC exposto: superfície clássica de enumeração Windows",
         "Bloquear na borda; só rede interna"),
    137: (70, "NetBIOS exposto: enumeração de rede Windows",
         "Bloquear 137-139 na borda"),
    139: (70, "NetBIOS/SMB legado exposto",
         "Bloquear na borda; SMB só interno e atualizado"),
    143: (55, "IMAP exposto: e-mail/credencial podem trafegar sem TLS",
         "Exigir IMAPS (993) ou desativar IMAP puro"),
    161: (70, "SNMP exposto: comunidade fraca vaza inventário inteiro",
         "SNMPv3 com autenticação ou restringir por IP"),
    389: (60, "LDAP exposto: enumeração de diretório/usuários",
         "LDAPS (636) e restringir por origem"),
    443: (20, "HTTPS exposto: esperado em serviço web público",
         "Manter certificado válido e TLS moderno (perfil tls)"),
    445: (85, "SMB exposto: alvo clássico de ransomware/propagação",
         "Nunca expor SMB à internet; VPN + segmentação"),
    1433: (85, "SQL Server exposto: banco de dados direto na rede",
           "Banco nunca público: VPN/bastion e firewall por origem"),
    1521: (85, "Oracle DB exposto: banco de dados direto na rede",
           "Banco nunca público: VPN/bastion e firewall por origem"),
    2049: (65, "NFS exposto: compartilhamento de arquivos de rede",
           "Restringir exports por IP e versão com autenticação"),
    2375: (95, "Docker API sem TLS exposta: controle total dos contêineres",
           "Fechar já: socket local ou TLS mútuo com autenticação"),
    2376: (70, "Docker API com TLS exposta",
           "Confirmar TLS mútuo e restringir por origem"),
    3306: (85, "MySQL/MariaDB exposto: banco de dados direto na rede",
           "Banco nunca público: VPN/bastion e firewall por origem"),
    3389: (80, "RDP exposto: alvo clássico de força bruta/ransomware",
           "RDP só via VPN/gateway com MFA; nunca direto"),
    5432: (85, "PostgreSQL exposto: banco de dados direto na rede",
           "Banco nunca público: VPN/bastion e firewall por origem"),
    5900: (80, "VNC exposto: controle remoto gráfico, autenticação fraca",
           "VNC só via túnel SSH/VPN com senha forte"),
    6379: (90, "Redis exposto: frequentemente sem senha = dados e RCE",
           "Bind local/VPN e requirepass; nunca público"),
    8080: (45, "HTTP alternativo exposto (painel/app muitas vezes sem TLS)",
           "Confirmar o que é, pôr atrás de HTTPS e autenticação"),
    8443: (35, "HTTPS alternativo exposto (painel de gestão comum)",
           "Restringir painel de gestão por IP/VPN"),
    9200: (85, "Elasticsearch exposto: dados pesquisáveis sem barreira",
           "Autenticação + TLS e nunca público"),
    11211: (80, "Memcached exposto: amplificação UDP e vazamento de cache",
            "Bind local e desativar UDP público"),
    27017: (90, "MongoDB exposto: banco historicamente aberto sem senha",
            "Autenticação obrigatória e nunca público"),
}
_SERVICO_RISCO = {  # quando a porta é não-padrão, o serviço manda
    "telnet": 23, "ftp": 21, "microsoft-ds": 445, "netbios-ssn": 139,
    "ms-wbt-server": 3389, "mysql": 3306, "postgresql": 5432,
    "mongodb": 27017, "redis": 6379, "vnc": 5900, "docker": 2375,
    "elasticsearch": 9200, "memcached": 11211, "snmp": 161,
    "ldap": 389, "pop3": 110, "imap": 143,
}


@dataclass
class Porta:
    porta: int
    protocolo: str
    estado: str
    servico: str
    versao: str = ""            # como reportada; "" = não identificada
    host: str = ""
    risco: int = 0
    sinal: str = ""
    recomendacao: str = ""

    @property
    def chave(self) -> str:
        return f"{self.host}|{self.porta}/{self.protocolo}"

    def rotulo(self) -> str:
        return (f"{self.porta}/{self.protocolo} {self.servico}"
                + (f" ({self.versao})" if self.versao else ""))


def risco_porta(porta: int, servico: str, versao: str = "") -> tuple[int, str, str]:
    """Risco 0-100 explicável de uma porta aberta. Sem versão = +5."""
    base = _SENSIVEIS.get(porta) or _SENSIVEIS.get(
        _SERVICO_RISCO.get((servico or "").lower(), -1))
    if base:
        risco, sinal, recomendacao = base
    elif (servico or "").lower() in ("ssh",):
        risco, sinal, recomendacao = (
            40, "SSH exposto: acesso remoto, alvo de força bruta",
            "Chave pública, sem senha, fail2ban e restringir por IP")
    elif (servico or "").lower() in ("https", "ssl/http", "ssl/https"):
        risco, sinal, recomendacao = (
            20, "HTTPS exposto: esperado em serviço web público",
            "Manter certificado válido e TLS moderno (perfil tls)")
    elif (servico or "").lower() in ("http", "http-proxy", "http-alt"):
        risco, sinal, recomendacao = (
            40, "Serviço HTTP exposto",
            "Confirmar necessidade, HTTPS e autenticação")
    elif not servico or servico in ("unknown", "?"):
        risco, sinal, recomendacao = (
            55, "Serviço não identificado exposto: ninguém sabe o que é",
            "Identificar o dono do serviço ou fechar a porta")
    else:
        risco, sinal, recomendacao = (
            35, f"Serviço '{servico}' exposto fora do inventário padrão",
            "Confrontar com o inventário esperado e fechar o desnecessário")
    if not versao:
        risco = min(100, risco + 5)
        sinal += "; versão não identificada (não dá p/ cruzar CVE)"
    return risco, sinal, recomendacao


def parse_nmap(saida: str) -> dict:
    """Saída -oN -> {hosts, portas_abertas, total_abertas}.

    Só portas com estado exatamente 'open' entram em portas_abertas;
    'open|filtered' fica registrado no host, sem virar alerta falso.
    """
    hosts: list[dict] = []
    atual: dict | None = None
    for linha in (saida or "").splitlines():
        linha = linha.rstrip()
        m = _HOST_RE.match(linha)
        if m:
            bruto = m.group(1).strip()
            ip_m = _HOST_IP_RE.match(bruto)
            atual = {"alvo": bruto,
                     "hostname": ip_m.group("nome") if ip_m else "",
                     "ip": ip_m.group("ip") if ip_m else bruto,
                     "status": "", "latencia": "", "mac": "",
                     "nao_mostradas": "", "service_info": "",
                     "portas": []}
            hosts.append(atual)
            continue
        if atual is None:
            continue
        m = _UP_RE.match(linha)
        if m:
            atual["status"] = "up"
            atual["latencia"] = m.group("lat") or ""
            continue
        if "Host seems down" in linha:
            atual["status"] = "down"
            continue
        m = _NOT_SHOWN_RE.match(linha)
        if m:
            atual["nao_mostradas"] = m.group(1).strip()
            continue
        m = _MAC_RE.match(linha)
        if m:
            atual["mac"] = m.group(1)
            continue
        m = _SERVICE_INFO_RE.match(linha)
        if m:
            atual["service_info"] = m.group(1).strip()
            continue
        m = _PORTA_RE.match(linha)
        if m:
            porta = Porta(porta=int(m.group("porta")),
                          protocolo=m.group("proto"),
                          estado=m.group("estado"),
                          servico=m.group("servico"),
                          versao=(m.group("versao") or "").strip(),
                          host=atual["ip"] or atual["alvo"])
            if porta.estado == "open":
                porta.risco, porta.sinal, porta.recomendacao = risco_porta(
                    porta.porta, porta.servico, porta.versao)
            atual["portas"].append(asdict(porta))
    abertas = [p for h in hosts for p in h["portas"]
               if p["estado"] == "open"]
    abertas.sort(key=lambda p: (-p["risco"], p["porta"]))
    return {"hosts": hosts, "portas_abertas": abertas,
            "total_abertas": len(abertas)}


def avaliar_portas(portas: list[dict]) -> tuple[int, list[str], list[dict]]:
    """Risco agregado + motivos + alertas (porta com risco >= 70)."""
    if not portas:
        return 10, ["Nenhuma porta TCP aberta no escopo varrido — "
                    "superfície mínima nesta coleta."], []
    maior = max(p["risco"] for p in portas)
    risco = min(100, maior + min(15, 3 * (len(portas) - 1)))
    motivos = [f"{len(portas)} porta(s) aberta(s); risco agregado {risco}/100 "
               f"(maior porta {maior}/100 + exposição acumulada)."]
    for p in portas[:5]:
        motivos.append(f"{p['porta']}/{p['protocolo']} {p['servico']}"
                       + (f" {p['versao']}" if p["versao"] else "")
                       + f" — risco {p['risco']}/100: {p['sinal']}.")
    alertas = [{"nivel": "ALTO" if p["risco"] >= 85 else "ATENÇÃO",
                "porta": f"{p['porta']}/{p['protocolo']}",
                "servico": p["servico"],
                "mensagem": f"Porta sensível aberta: {p['porta']}/"
                            f"{p['protocolo']} {p['servico']} "
                            f"(risco {p['risco']}/100) — {p['sinal']}. "
                            f"Ação: {p['recomendacao']}."}
               for p in portas if p["risco"] >= 70]
    return risco, motivos, alertas


def _esc(texto) -> str:
    return str(texto or "—").replace("|", "\\|").replace("\n", " ")


def _icone(risco: int) -> str:
    return "🔴" if risco >= 70 else "🟠" if risco >= 40 else "🟢"


def tabela_portas_markdown(portas: list[dict]) -> str:
    """Tabela visual de portas/serviços/versões/risco p/ relatório."""
    if not portas:
        return ("| Porta | Serviço | Versão | Risco | Sinal |\n"
                "|---|---|---|---|---|\n"
                "| — | nenhuma porta aberta | — | 🟢 10/100 | "
                "superfície mínima nesta coleta |")
    linhas = ["| Porta | Serviço | Versão | Risco | Sinal |",
              "|---|---|---|---|---|"]
    for p in sorted(portas, key=lambda x: (-x["risco"], x["porta"])):
        linhas.append(
            f"| {p['porta']}/{p['protocolo']} | {_esc(p['servico'])} | "
            f"{_esc(p['versao'] or 'não identificada')} | "
            f"{_icone(p['risco'])} {p['risco']}/100 | {_esc(p['sinal'])} |")
    return "\n".join(linhas)


def comparar_portas(antes: list[dict], agora: list[dict]) -> dict:
    """Antes/depois de portas: novas, fechadas, versão/serviço mudou.

    Alertas: porta sensível nova = ALTO; porta nova = ATENÇÃO; versão
    que mudou = ATENÇÃO (conferir atualização legítima); fechada =
    POSITIVO. Chave = host|porta/protocolo.
    """
    def mapa(portas):
        return {f"{p.get('host','')}|{p['porta']}/{p['protocolo']}": p
                for p in portas}
    a, b = mapa(antes or []), mapa(agora or [])
    novas = [b[k] for k in sorted(set(b) - set(a))]
    fechadas = [a[k] for k in sorted(set(a) - set(b))]
    mudancas, alertas = [], []
    for p in novas:
        nivel = "ALTO" if p["risco"] >= 70 else "ATENÇÃO"
        alertas.append({"nivel": nivel, "tipo": "porta_nova",
                        "mensagem": f"Porta NOVA aberta desde a rodada "
                                    f"anterior: {p['porta']}/{p['protocolo']} "
                                    f"{p['servico']}"
                                    + (f" {p['versao']}" if p["versao"] else "")
                                    + f" (risco {p['risco']}/100) — "
                                    f"{p['sinal']}. Ação: {p['recomendacao']}."})
    for p in fechadas:
        alertas.append({"nivel": "POSITIVO", "tipo": "porta_fechada",
                        "mensagem": f"Porta fechada desde a rodada anterior: "
                                    f"{p['porta']}/{p['protocolo']} "
                                    f"{p['servico']} — exposição removida."})
    for chave in sorted(set(a) & set(b)):
        x, y = a[chave], b[chave]
        if x.get("versao", "") != y.get("versao", "") \
                or x.get("servico") != y.get("servico"):
            mudancas.append({"chave": chave,
                             "antes": f"{x['servico']} {x.get('versao','')}".strip(),
                             "agora": f"{y['servico']} {y.get('versao','')}".strip()})
            alertas.append({"nivel": "ATENÇÃO", "tipo": "versao_mudou",
                            "mensagem": f"Serviço/versão mudou em "
                                        f"{y['porta']}/{y['protocolo']}: "
                                        f"'{x['servico']} {x.get('versao','')}' → "
                                        f"'{y['servico']} {y.get('versao','')}' — "
                                        "confirmar atualização legítima."})
    ordem = {"ALTO": 0, "ATENÇÃO": 1, "POSITIVO": 2}
    alertas.sort(key=lambda al: ordem.get(al["nivel"], 3))
    return {"novas": novas, "fechadas": fechadas, "mudancas": mudancas,
            "alertas": alertas}
