"""Perfis web defensivos governados: TLS, HTTP e DNS/e-mail.

Mesmas regras do OffSec: autorização escrita, escopo exato, janela,
aprovação humana, dry-run por padrão e auditoria hash-chain. Python puro
(stdlib), Windows e Kali, sem dependência paga. Coleta defensiva apenas:
validade/protocolo do certificado, cabeçalhos/redirect/cookies e registros
públicos SPF/DKIM/DMARC. Nenhuma exploração.
"""
from __future__ import annotations
import hashlib, http.client, socket, ssl, struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from .offsec import Authorization, OffSecBlocked, _validar_alvo
from .tools import Finding

PERFIS_WEB = {
    "tls": "Certificado TLS: validade, emissor, protocolo negociado.",
    "http": "HTTP: redirect para HTTPS, cabeçalhos de segurança, flags de cookie.",
    "dns": "DNS/e-mail: SPF, DKIM e DMARC públicos do domínio.",
}
_CABECALHOS = ["strict-transport-security", "content-security-policy",
               "x-content-type-options", "x-frame-options",
               "referrer-policy", "permissions-policy"]
# Coleta que falhou (timeout, conexão recusada, DNS...) NÃO é risco 0:
# "não verificado" não é "seguro". 40 = atenção declarada, sem afirmar
# vulnerabilidade — o erro real vai na evidência, nenhum dado é inventado.
RISCO_INDISPONIVEL = 40


@dataclass
class WebPlan:
    perfil: str
    alvo: str
    dry_run: bool
    autorizacao_ref: str
    aprovador: str
    opcoes: dict = field(default_factory=dict)


def _tls_real(alvo, porta=443, timeout=10):
    ctx = ssl.create_default_context()
    with socket.create_connection((alvo, porta), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=alvo) as ss:
            cert = ss.getpeercert()
            return {"protocolo": ss.version(), "cifra": ss.cipher()[0],
                    "valido_de": cert.get("notBefore"),
                    "valido_ate": cert.get("notAfter"),
                    "emissor": dict(x[0] for x in cert.get("issuer", [])),
                    "sujeito": dict(x[0] for x in cert.get("subject", []))}


def _http_real(alvo, timeout=10):
    out = {}
    for esquema, porta, cls in (("http", 80, http.client.HTTPConnection),
                                ("https", 443, http.client.HTTPSConnection)):
        try:
            conn = cls(alvo, porta, timeout=timeout,
                       **({"context": ssl.create_default_context()}
                          if esquema == "https" else {}))
            conn.request("GET", "/", headers={"User-Agent": "DEXX-Agente-SOC/0.5.0"})
            resp = conn.getresponse(); resp.read(4096)
            out[esquema] = {"status": resp.status,
                            "location": resp.getheader("Location"),
                            "headers": {k.lower(): v for k, v in resp.getheaders()},
                            "cookies": [v for k, v in resp.getheaders()
                                        if k.lower() == "set-cookie"]}
            conn.close()
        except Exception as e:  # evidência, não crash
            out[esquema] = {"erro": f"{type(e).__name__}: {e}"}
    return out


def _dns_txt(nome, servidor="8.8.8.8", timeout=5):
    """Consulta TXT mínima via UDP (stdlib). Retorna lista de strings."""
    tid = 0x4445
    qname = b"".join(bytes([len(p)]) + p.encode() for p in nome.split(".")) + b"\x00"
    pacote = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 16, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout); s.sendto(pacote, (servidor, 53))
        dados, _ = s.recvfrom(4096)
    if len(dados) < 12 or struct.unpack(">H", dados[:2])[0] != tid:
        return []
    qd, an = struct.unpack(">HH", dados[4:8]); pos = 12
    def pular_nome(pos):
        while pos < len(dados):
            n = dados[pos]
            if n == 0: return pos + 1
            if n & 0xC0 == 0xC0: return pos + 2
            pos += n + 1
        return pos
    for _ in range(qd):
        pos = pular_nome(pos) + 4
    textos = []
    for _ in range(an):
        pos = pular_nome(pos)
        if pos + 10 > len(dados): break
        tipo, _cls, _ttl, rdlen = struct.unpack(">HHIH", dados[pos:pos+10]); pos += 10
        rdata = dados[pos:pos+rdlen]; pos += rdlen
        if tipo == 16:
            partes, i = [], 0
            while i < len(rdata):
                n = rdata[i]; partes.append(rdata[i+1:i+1+n].decode(errors="replace")); i += n + 1
            textos.append("".join(partes))
    return textos


def _dns_real(alvo, seletor="default"):
    return {"spf": [t for t in _dns_txt(alvo) if t.lower().startswith("v=spf1")],
            "dmarc": _dns_txt(f"_dmarc.{alvo}"),
            "dkim": _dns_txt(f"{seletor}._domainkey.{alvo}"),
            "seletor_dkim": seletor}


def analisar_tls(d):
    motivos, risco = [], 10
    proto = d.get("protocolo") or ""
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        risco += 50; motivos.append(f"Protocolo fraco negociado: {proto}.")
    else:
        motivos.append(f"Protocolo negociado: {proto or 'desconhecido'}.")
    ate = d.get("valido_ate")
    if ate:
        try:
            fim = datetime.strptime(ate, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            dias = (fim - datetime.now(timezone.utc)).days
            motivos.append(f"Certificado válido até {ate} ({dias} dias).")
            if dias < 0: risco += 60; motivos.append("Certificado VENCIDO.")
            elif dias < 30: risco += 30; motivos.append("Certificado vence em menos de 30 dias.")
        except ValueError:
            motivos.append(f"Validade do certificado: {ate}.")
    return min(risco, 100), motivos


def analisar_http(d):
    motivos, risco = [], 10
    http, https = d.get("http", {}), d.get("https", {})
    loc = (http.get("location") or "")
    if http.get("status") in (301, 302, 307, 308) and loc.startswith("https://"):
        motivos.append("HTTP redireciona para HTTPS.")
    elif "erro" not in http:
        risco += 30; motivos.append("HTTP não redireciona para HTTPS (ou responde sem TLS).")
    headers = https.get("headers", {})
    faltando = [h for h in _CABECALHOS if h not in headers]
    if faltando:
        risco += min(40, 8 * len(faltando))
        motivos.append("Cabeçalhos de segurança ausentes: " + ", ".join(faltando) + ".")
    else:
        motivos.append("Cabeçalhos de segurança principais presentes.")
    for cookie in https.get("cookies", []):
        baixo = cookie.lower()
        faltas = [f for f in ("secure", "httponly", "samesite") if f not in baixo]
        if faltas:
            risco += 15; motivos.append(f"Cookie sem flags: {', '.join(faltas)}.")
    return min(risco, 100), motivos


def analisar_dns(d):
    motivos, risco = [], 10
    if d.get("spf"): motivos.append("SPF publicado: " + d["spf"][0][:120])
    else: risco += 30; motivos.append("Sem SPF: facilita e-mail falsificado em nome do domínio.")
    dmarc = " ".join(d.get("dmarc", [])).lower()
    if "v=dmarc1" in dmarc:
        motivos.append("DMARC publicado.")
        if "p=none" in dmarc: risco += 15; motivos.append("DMARC em p=none (só monitora, não bloqueia).")
    else: risco += 30; motivos.append("Sem DMARC: sem política contra falsificação de remetente.")
    if d.get("dkim"): motivos.append(f"DKIM publicado (seletor {d.get('seletor_dkim','default')}).")
    else: risco += 20; motivos.append(f"DKIM não encontrado no seletor {d.get('seletor_dkim','default')} (pode usar outro seletor).")
    return min(risco, 100), motivos


_ANALISADORES = {"tls": analisar_tls, "http": analisar_http, "dns": analisar_dns}
_REAIS = {"tls": _tls_real, "http": _http_real, "dns": _dns_real}


class WebAgent:
    def __init__(self, audit):
        self.audit = audit

    def planejar(self, perfil, alvo, autorizacao, aprovador,
                 executar=False, agora=None, **opcoes):
        agora = agora or datetime.now(timezone.utc)
        if perfil not in PERFIS_WEB:
            raise OffSecBlocked(f"perfil web '{perfil}' fora da allowlist {sorted(PERFIS_WEB)}")
        _validar_alvo(alvo)
        if autorizacao is None:
            self.audit.append("web_blocked", {"perfil": perfil, "alvo": alvo,
                                              "motivo": "sem autorização escrita"})
            raise OffSecBlocked("checagem web sem autorização escrita é proibida — bloqueado")
        erros = autorizacao.validar(alvo, agora)
        if erros:
            self.audit.append("web_blocked", {"perfil": perfil, "alvo": alvo,
                                              "motivo": "; ".join(erros)})
            raise OffSecBlocked("autorização inválida: " + "; ".join(erros))
        if not aprovador or not aprovador.strip():
            self.audit.append("web_blocked", {"perfil": perfil, "alvo": alvo,
                                              "motivo": "sem aprovação humana registrada"})
            raise OffSecBlocked("aprovação humana registrada é obrigatória antes da execução")
        plano = WebPlan(perfil, alvo, dry_run=not executar,
                        autorizacao_ref=autorizacao.referencia,
                        aprovador=aprovador, opcoes=opcoes)
        self.audit.append("web_plan", {"perfil": perfil, "alvo": alvo,
                                       "dry_run": plano.dry_run,
                                       "autorizacao_ref": autorizacao.referencia,
                                       "autorizante": autorizacao.autorizante,
                                       "aprovador": aprovador})
        return plano

    def executar(self, plano, runner=None):
        if plano.dry_run:
            self.audit.append("web_dry_run", {"perfil": plano.perfil, "alvo": plano.alvo})
            return Finding(f"web-{plano.perfil}",
                           f"Checagem {plano.perfil.upper()} autorizada (dry-run) — {plano.alvo}",
                           0, ["Dry-run: nenhuma conexão foi feita.",
                               PERFIS_WEB[plano.perfil],
                               f"Autorização: {plano.autorizacao_ref} · Aprovação humana: {plano.aprovador}"],
                           {"perfil": plano.perfil, "alvo": plano.alvo, "dry_run": True,
                            "autorizacao_ref": plano.autorizacao_ref},
                           ["Revisar escopo/janela e só então executar com --executar."])
        try:
            dados = runner(plano.alvo, **plano.opcoes) if runner else \
                _REAIS[plano.perfil](plano.alvo, **plano.opcoes)
        except (OSError, http.client.HTTPException) as e:
            # TimeoutError/ConnectionRefused/gaierror/SSLError são OSError.
            # Erro de rede vira achado INDISPONÍVEL — nunca derruba a
            # rodada autônoma nem vira dado inventado.
            return self._indisponivel(plano, f"{type(e).__name__}: {e}")
        if plano.perfil == "http" and isinstance(dados, dict) \
                and "erro" in dados.get("http", {}) \
                and "erro" in dados.get("https", {}):
            # _http_real já captura por esquema; os dois fora do ar =
            # indisponível, não "sem cabeçalhos de segurança".
            return self._indisponivel(
                plano, f"http: {dados['http']['erro']} · "
                       f"https: {dados['https']['erro']}", dados=dados)
        risco, motivos = _ANALISADORES[plano.perfil](dados)
        self.audit.append("web_run", {"perfil": plano.perfil, "alvo": plano.alvo,
                                      "autorizacao_ref": plano.autorizacao_ref,
                                      "aprovador": plano.aprovador, "risco": risco,
                                      "dados_sha256": hashlib.sha256(
                                          repr(sorted(dados.items())).encode()).hexdigest()})
        return Finding(f"web-{plano.perfil}",
                       f"Checagem {plano.perfil.upper()} autorizada — {plano.alvo}",
                       risco, motivos,
                       {"perfil": plano.perfil, "alvo": plano.alvo, "dry_run": False,
                        "autorizacao_ref": plano.autorizacao_ref, "dados": dados},
                       ["Corrigir os itens apontados e repetir na nova janela autorizada."])

    def _indisponivel(self, plano, erro, dados=None):
        """Falha de coleta declarada: erro real, risco de atenção, sem
        inventar certificado/cabeçalho/registro que não foi coletado."""
        detalhe = str(erro)[:300]
        self.audit.append("web_indisponivel",
                          {"perfil": plano.perfil, "alvo": plano.alvo,
                           "autorizacao_ref": plano.autorizacao_ref,
                           "aprovador": plano.aprovador,
                           "risco": RISCO_INDISPONIVEL, "erro": detalhe})
        evidencia = {"perfil": plano.perfil, "alvo": plano.alvo,
                     "dry_run": False, "indisponivel": True,
                     "autorizacao_ref": plano.autorizacao_ref,
                     "erro": detalhe}
        if dados is not None:
            evidencia["dados"] = dados
        return Finding(
            f"web-{plano.perfil}",
            f"Checagem {plano.perfil.upper()} INDISPONÍVEL — {plano.alvo}",
            RISCO_INDISPONIVEL,
            [f"Não consegui coletar {plano.perfil.upper()} de "
             f"{plano.alvo}: {detalhe}.",
             "Nenhum dado foi inventado: sem coleta, esta checagem fica "
             "não verificada de propósito.",
             f"Risco {RISCO_INDISPONIVEL}/100 = atenção por não ter "
             "verificado; não é vulnerabilidade confirmada nem garantia "
             "de segurança."],
            evidencia,
            ["Conferir se o alvo/serviço está no ar e acessível da "
             "máquina do agente e repetir na janela autorizada.",
             "Se esse serviço não deveria existir no alvo, remover o "
             "perfil do plano aprovado em vez de ignorar o alerta."])
