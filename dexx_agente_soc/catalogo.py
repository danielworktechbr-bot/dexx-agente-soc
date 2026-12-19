"""Catálogo governado de ferramentas Kali — só inventário, nunca execução.

O comando ``catalogo`` responde "o que existe nesta máquina, em qual
categoria, e qual é o status no produto?" sem rodar varredura, exploit,
quebra de senha ou qualquer ação contra alvo:

- detecção de instalação via ``shutil.which`` (PATH local);
- versão via argv FIXO e seguro de versão/ajuda (``--version`` e
  equivalentes), ``shell=False``, timeout curto, saída truncada;
- ferramenta gráfica/framework pesado (Autopsy, Metasploit) NÃO é
  lançado nem para versão — declarado, não inventado;
- cada ferramenta tem status explícito:
  ``no agente`` (já integrada e governada),
  ``perfil governado futuro`` (só entra como perfil fixo com
  autorização escrita/escopo/janela/aprovação, como o nmap), ou
  ``somente lab pessoal — não vendável`` (sqlmap, hydra, john,
  hashcat, metasploit, aircrack-ng: catalogados para o lab do
  operador, fora do produto que se vende a cliente).

Forense: ferramenta catalogada não autoriza analisar mídia de
terceiro. Uso forense exige cópia/imagem autorizada, hash antes e
depois e cadeia de custódia registrada — nunca alterar o original.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import unicodedata
from dataclasses import dataclass

CATEGORIAS = [
    "descoberta", "varredura", "web", "TLS", "DNS", "SMB/LDAP",
    "wireless", "logs", "SIEM/EDR", "threat intel", "OSINT",
    "forense", "relatorio",
]

NO_AGENTE = "no agente"
FUTURO = "perfil governado futuro"
LAB = "somente lab pessoal — não vendável"

NOTA_FORENSE = (
    "Forense: só sobre cópia/imagem autorizada, com hash antes/depois "
    "e cadeia de custódia registrada; nunca alterar a mídia original. "
    "Catalogar a ferramenta não autoriza analisar dado de terceiro.")

LIMITES = [
    "Catálogo é inventário local: detecta binário no PATH e lê a "
    "versão por argv fixo seguro; não executa varredura, exploit, "
    "quebra de senha nem ação contra alvo algum.",
    "Ferramenta instalada não significa perfil liberado: perfil novo "
    "só entra governado (autorização escrita, escopo, janela, "
    "aprovação humana, argv fixo, auditoria), como o nmap hoje.",
    "Ferramenta 'somente lab pessoal' fica fora do produto vendável; "
    "uso apenas no lab próprio/autorizado do operador.",
    "Versão ausente/erro é declarado como indisponível, nunca "
    "inventado; GUI/framework pesado não é lançado para versão.",
    NOTA_FORENSE,
]


class CatalogoBlocked(Exception):
    """Pedido de catálogo recusado (ex.: categoria desconhecida)."""


@dataclass(frozen=True)
class Ferramenta:
    nome: str
    categoria: str
    binarios: tuple = ()          # candidatos no PATH (1º encontrado)
    versao_argv: tuple | None = ("--version",)  # None = não lançar
    status: str = FUTURO
    descricao: str = ""
    nota: str = ""
    interno: bool = False         # módulo do próprio agente

    @property
    def lab_only(self) -> bool:
        return self.status == LAB


def _f(nome, categoria, binarios=(), versao_argv=("--version",),
       status=FUTURO, descricao="", nota="", interno=False):
    if isinstance(binarios, str):
        binarios = (binarios,)
    return Ferramenta(nome, categoria, tuple(binarios), versao_argv,
                      status, descricao, nota, interno)


CATALOGO: list[Ferramenta] = [
    # --- descoberta -------------------------------------------------
    _f("traceroute", "descoberta", "traceroute",
       descricao="caminho de rede até host autorizado"),
    _f("subfinder", "descoberta", "subfinder", ("-version",),
       descricao="subdomínios passivos de domínio autorizado"),
    _f("amass", "descoberta", "amass", ("-version",),
       descricao="mapeamento de superfície/subdomínios autorizado"),
    # --- varredura --------------------------------------------------
    _f("nmap", "varredura", "nmap", status=NO_AGENTE,
       descricao="portas/serviços — perfis nmap-servicos/nmap-portas "
                 "governados já no agente (dry-run padrão)"),
    _f("hydra", "varredura", "hydra", ("-h",), status=LAB,
       descricao="força bruta de credencial",
       nota="LAB ONLY: fora do produto vendável"),
    _f("metasploit", "varredura", "msfconsole", None, status=LAB,
       descricao="framework de exploração",
       nota="LAB ONLY: fora do produto vendável; nem a versão é "
            "consultada (não lança o framework)"),
    # --- web --------------------------------------------------------
    _f("nikto", "web", "nikto", ("-Version",),
       descricao="checagens web conhecidas em alvo autorizado"),
    _f("nuclei", "web", "nuclei", ("-version",),
       descricao="templates de checagem em alvo autorizado; perfil "
                 "futuro só com templates fixos revisados"),
    _f("gobuster", "web", "gobuster", ("version",),
       descricao="descoberta de diretórios/DNS em alvo autorizado"),
    _f("whatweb", "web", "whatweb",
       descricao="fingerprint de tecnologia web autorizada"),
    _f("httpx", "web", "httpx", ("-version",),
       descricao="sondagem HTTP de hosts autorizados "
                 "(ProjectDiscovery; não confundir com a lib Python)"),
    _f("ffuf", "web", "ffuf", ("-V",),
       descricao="fuzzing web em alvo autorizado, perfil fixo futuro"),
    _f("sqlmap", "web", "sqlmap", status=LAB,
       descricao="injeção SQL automatizada",
       nota="LAB ONLY: fora do produto vendável"),
    # --- TLS --------------------------------------------------------
    _f("perfis tls/http/dns do agente", "TLS", interno=True,
       status=NO_AGENTE,
       descricao="certificado/protocolo, cabeçalhos/cookies e "
                 "SPF/DKIM/DMARC governados já no agente"),
    _f("sslscan", "TLS", "sslscan",
       descricao="protocolos/cifras TLS de alvo autorizado"),
    _f("testssl.sh", "TLS", ("testssl.sh", "testssl"),
       descricao="auditoria TLS detalhada de alvo autorizado"),
    # --- DNS --------------------------------------------------------
    _f("dig", "DNS", "dig", ("-v",),
       descricao="consulta DNS de domínio autorizado"),
    _f("whois", "DNS", "whois",
       descricao="registro público de domínio/IP"),
    # --- SMB/LDAP ---------------------------------------------------
    _f("enum4linux-ng", "SMB/LDAP", "enum4linux-ng", ("-h",),
       descricao="enumeração SMB de alvo autorizado"),
    _f("smbclient", "SMB/LDAP", "smbclient",
       descricao="listagem SMB autorizada (sem acesso a dado alheio)"),
    _f("ldapsearch", "SMB/LDAP", "ldapsearch", ("-VV",),
       descricao="consulta LDAP autorizada de base definida"),
    # --- wireless ---------------------------------------------------
    _f("kismet", "wireless", "kismet",
       descricao="monitoramento wireless da rede própria/autorizada"),
    _f("aircrack-ng", "wireless", "aircrack-ng", ("--help",),
       status=LAB, descricao="auditoria/quebra de chave wireless",
       nota="LAB ONLY: fora do produto vendável; só rede própria"),
    # --- logs -------------------------------------------------------
    _f("logs do agente", "logs", interno=True, status=NO_AGENTE,
       descricao="auth.log/syslog/access.log local e tempo real, "
                 "governado, já no agente"),
    _f("tshark", "logs", "tshark", ("-v",),
       descricao="análise de captura .pcap autorizada (arquivo)"),
    _f("tcpdump", "logs", "tcpdump",
       descricao="captura/análise de tráfego da rede autorizada"),
    _f("wireshark", "logs", "wireshark",
       descricao="análise gráfica de captura autorizada"),
    # --- SIEM/EDR ---------------------------------------------------
    _f("siem-edr do agente", "SIEM/EDR", interno=True, status=NO_AGENTE,
       descricao="ingestão governada de export Wazuh/CEF/syslog/"
                 "Defender-Sysmon já no agente; não substitui o "
                 "produto SIEM/EDR nem é agente no endpoint"),
    # --- threat intel -----------------------------------------------
    _f("GlobalSOC ao vivo / CVE do agente", "threat intel",
       interno=True, status=NO_AGENTE,
       descricao="priorização CVE CVSS+EPSS+KEV e API local do "
                 "GlobalSOC já no agente"),
    # --- OSINT ------------------------------------------------------
    _f("DEXX Hunt", "OSINT", interno=True, status=NO_AGENTE,
       descricao="pegada pública de username com aprovação humana; "
                 "execução de rede fica no Hunt, não no agente"),
    _f("sherlock", "OSINT", "sherlock",
       descricao="username em sites públicos (autorizado)"),
    _f("theHarvester", "OSINT", "theHarvester", ("-h",),
       descricao="coleta pública de domínio autorizado"),
    # --- forense ----------------------------------------------------
    _f("autopsy", "forense", "autopsy", None,
       descricao="análise forense gráfica de imagem autorizada",
       nota="GUI: versão não consultada (não lança a interface); "
            + NOTA_FORENSE),
    _f("sleuthkit/fls", "forense", "fls", ("-V",),
       descricao="listagem de arquivos de imagem autorizada (TSK)",
       nota=NOTA_FORENSE),
    _f("volatility3/vol", "forense", ("vol", "vol.py", "volatility3"),
       ("--help",),
       descricao="análise de memória capturada autorizada",
       nota=NOTA_FORENSE),
    _f("bulk_extractor", "forense", "bulk_extractor", ("-V",),
       descricao="extração de artefatos de imagem autorizada",
       nota=NOTA_FORENSE),
    _f("foremost", "forense", "foremost", ("-V",),
       descricao="recuperação por assinatura em cópia autorizada",
       nota=NOTA_FORENSE),
    _f("exiftool", "forense", "exiftool", ("-ver",),
       descricao="metadados de arquivo autorizado",
       nota=NOTA_FORENSE),
    _f("hashdeep", "forense", "hashdeep", ("-v",),
       descricao="hashes e conferência de integridade/custódia",
       nota=NOTA_FORENSE),
    _f("john", "forense", "john", status=LAB,
       descricao="quebra de hash/senha",
       nota="LAB ONLY: fora do produto vendável; só hash próprio/"
            "autorizado em lab"),
    _f("hashcat", "forense", "hashcat", status=LAB,
       descricao="quebra de hash por GPU",
       nota="LAB ONLY: fora do produto vendável; só hash próprio/"
            "autorizado em lab"),
    # --- relatorio --------------------------------------------------
    _f("painel + relatorio assinado do agente", "relatorio",
       interno=True, status=NO_AGENTE,
       descricao="painel HTML local, antes/depois e relatório "
                 "assinado HMAC já no agente"),
]

_ALIASES = {
    "smb": "SMB/LDAP", "ldap": "SMB/LDAP", "smb ldap": "SMB/LDAP",
    "siem": "SIEM/EDR", "edr": "SIEM/EDR", "siem edr": "SIEM/EDR",
    "threat": "threat intel", "intel": "threat intel",
    "threat-intel": "threat intel", "relatorio": "relatorio",
    "relatorios": "relatorio",
}


def _normalizar(texto: str) -> str:
    sem_acento = unicodedata.normalize("NFKD", texto or "")
    sem_acento = "".join(c for c in sem_acento
                         if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", sem_acento.strip().lower()
                  .replace("_", " ").replace("/", " ")).strip()


def resolver_categoria(categoria: str | None) -> str | None:
    """Categoria válida (aceita alias/acento/caixa) ou bloqueio."""
    if not categoria:
        return None
    chave = _normalizar(categoria)
    for cat in CATEGORIAS:
        if _normalizar(cat) == chave:
            return cat
    if chave in _ALIASES:
        return _ALIASES[chave]
    if categoria.strip().lower() in _ALIASES:
        return _ALIASES[categoria.strip().lower()]
    raise CatalogoBlocked(
        f"categoria desconhecida: {categoria!r} — válidas: "
        + ", ".join(CATEGORIAS))


def _versao_de_saida(texto: str) -> str | None:
    for linha in (texto or "").splitlines():
        linha = linha.strip()
        if linha and any(c.isdigit() for c in linha):
            return linha[:120]
    return None


def _runner_padrao(argv, timeout):
    return subprocess.run(argv, capture_output=True, text=True,
                          errors="replace", timeout=timeout, shell=False)


def coletar_catalogo(categoria=None, which_fn=None, runner=None,
                     timeout=5.0, consultar_versao=True) -> dict:
    """Inventário local. which/runner injetáveis p/ teste.

    Nunca executa a ferramenta: no máximo o argv fixo de versão,
    com shell=False e timeout, só se o binário existir no PATH.
    """
    cat = resolver_categoria(categoria)
    which = which_fn or shutil.which
    run = runner or _runner_padrao
    ferramentas = []
    for f in CATALOGO:
        if cat and f.categoria != cat:
            continue
        caminho = None
        binario = None
        if f.interno:
            instalado = True
        else:
            for candidato in f.binarios:
                caminho = which(candidato)
                if caminho:
                    binario = candidato
                    break
            instalado = caminho is not None
        versao = None
        versao_erro = None
        if f.interno:
            from . import __version__
            versao = f"módulo do agente {__version__}"
        elif not instalado:
            versao_erro = "não instalada nesta máquina (PATH)"
        elif not consultar_versao:
            versao_erro = "versão não consultada (--sem-versao)"
        elif f.versao_argv is None:
            versao_erro = ("versão não consultada por segurança "
                           "(GUI/framework não é lançado)")
        else:
            argv = [caminho, *f.versao_argv]
            try:
                proc = run(argv, timeout)
                versao = _versao_de_saida(
                    (getattr(proc, "stdout", "") or "") + "\n"
                    + (getattr(proc, "stderr", "") or ""))
                if versao is None:
                    versao_erro = ("saída de versão não reconhecida "
                                   f"(código {getattr(proc, 'returncode', '?')})")
            except subprocess.TimeoutExpired:
                versao_erro = f"timeout de {timeout}s na consulta de versão"
            except OSError as e:
                versao_erro = f"erro ao consultar versão: {e}"
        ferramentas.append({
            "nome": f.nome, "categoria": f.categoria,
            "binario": binario or (f.binarios[0] if f.binarios else None),
            "caminho": caminho, "instalado": instalado,
            "versao": versao, "versao_erro": versao_erro,
            "status": f.status, "lab_only": f.lab_only,
            "interno": f.interno, "descricao": f.descricao,
            "nota": f.nota,
        })
    resumo = {
        "total": len(ferramentas),
        "instaladas": sum(1 for x in ferramentas if x["instalado"]),
        "no_agente": sum(1 for x in ferramentas
                         if x["status"] == NO_AGENTE),
        "perfil_governado_futuro": sum(1 for x in ferramentas
                                       if x["status"] == FUTURO),
        "somente_lab_pessoal": sum(1 for x in ferramentas
                                   if x["lab_only"]),
    }
    return {"categorias": [cat] if cat else list(CATEGORIAS),
            "ferramentas": ferramentas, "resumo": resumo,
            "limites": list(LIMITES), "nota_forense": NOTA_FORENSE}


def catalogo_texto(dados: dict) -> str:
    linhas = ["# Catálogo governado de ferramentas — DEXX Agente SOC",
              "",
              "Inventário local (PATH + versão por argv fixo seguro). "
              "Nada foi executado contra alvo algum.", ""]
    for cat in dados["categorias"]:
        itens = [x for x in dados["ferramentas"]
                 if x["categoria"] == cat]
        if not itens:
            continue
        linhas.append(f"## {cat}")
        for x in itens:
            icone = "🧪" if x["lab_only"] else ("✅" if x["instalado"]
                                                else "⬜")
            estado = ("instalada" if x["instalado"]
                      else "não encontrada nesta máquina")
            versao = x["versao"] or f"versão indisponível ({x['versao_erro']})"
            linhas.append(
                f"- {icone} **{x['nome']}** — {estado} · {versao} · "
                f"status: {x['status']}"
                + (" · LAB ONLY" if x["lab_only"] else ""))
            if x["descricao"]:
                linhas.append(f"  - {x['descricao']}")
            if x["caminho"]:
                linhas.append(f"  - caminho: {x['caminho']}")
            if x["nota"]:
                linhas.append(f"  - nota: {x['nota']}")
        linhas.append("")
    r = dados["resumo"]
    linhas += [
        f"Resumo: {r['instaladas']}/{r['total']} instalada(s) · "
        f"{r['no_agente']} no agente · "
        f"{r['perfil_governado_futuro']} perfil governado futuro · "
        f"{r['somente_lab_pessoal']} somente lab pessoal (não vendável).",
        "", "Limites honestos:"]
    linhas += [f"- {limite}" for limite in dados["limites"]]
    return "\n".join(linhas)
