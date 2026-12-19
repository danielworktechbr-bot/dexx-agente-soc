"""Rastreio de abertura de e-mail — transparente, consentido e minimizado.

Pixel 1x1 com token único por envio. O registro local guarda apenas
campanha, rótulo do envio e data/hora das aberturas (primeira, última e
contagem). Nenhum IP (nem completo nem parcial), nenhum user-agent,
nenhum fingerprint: minimização LGPD por desenho.

Governança, no mesmo padrão do restante do agente: campanha só nasce com
base legal declarada e transparência confirmada (destinatário informado
de que a abertura pode ser medida). Sem isso, bloqueio.

Limite honesto: clientes de e-mail podem bloquear imagens/pixel, e
proxies de privacidade podem pré-carregar o pixel. Abertura registrada
não é prova absoluta de leitura; ausência de registro não prova que o
e-mail não foi lido.
"""
from __future__ import annotations
import hashlib, json, os, secrets, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

# GIF transparente 1x1 (43 bytes), padrão de mercado.
PIXEL_GIF = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000"
    "010001000002024401003b")


class TrackingBlocked(Exception):
    """Campanha recusada: falta base legal ou transparência."""


def _hash_token(token: str) -> str:
    # Só o hash do token fica no registro: vazar o arquivo não vaza tokens.
    return hashlib.sha256(token.encode()).hexdigest()


def _agora(quando: datetime | None) -> datetime:
    quando = quando or datetime.now(timezone.utc)
    if quando.tzinfo is None:
        raise ValueError("data/hora precisa de timezone")
    return quando


class RegistroRastreio:
    """Registro local (JSON) de campanhas, envios e aberturas."""

    def __init__(self, caminho: str | Path):
        self.caminho = Path(caminho)
        self._dados = {"campanhas": {}}
        if self.caminho.exists():
            self._dados = json.loads(self.caminho.read_text(encoding="utf-8"))

    # -- persistência -------------------------------------------------
    def _salvar(self) -> None:
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.caminho.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._dados, f, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.caminho)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    # -- campanha -----------------------------------------------------
    def criar_campanha(self, nome: str, base_legal: str,
                       transparencia: bool) -> dict:
        """Cria campanha. Exige base legal declarada e transparência.

        base_legal: fundamento do tratamento (ex.: "consentimento",
        "legítimo interesse avaliado"). transparencia: o destinatário foi
        informado de que a abertura pode ser medida. Sem os dois, bloqueia.
        """
        if not nome.strip():
            raise TrackingBlocked("campanha sem nome")
        if not base_legal or not base_legal.strip():
            raise TrackingBlocked(
                "rastreio exige base legal declarada (LGPD); campanha recusada")
        if not transparencia:
            raise TrackingBlocked(
                "rastreio exige transparência: destinatário informado de "
                "que a abertura pode ser medida; campanha recusada")
        if nome in self._dados["campanhas"]:
            raise TrackingBlocked(f"campanha já existe: {nome}")
        campanha = {"base_legal": base_legal.strip(), "transparencia": True,
                    "criada_em": _agora(None).isoformat(), "envios": {}}
        self._dados["campanhas"][nome] = campanha
        self._salvar()
        return campanha

    def _campanha(self, nome: str) -> dict:
        try:
            return self._dados["campanhas"][nome]
        except KeyError:
            raise TrackingBlocked(f"campanha desconhecida: {nome}") from None

    # -- envio / token --------------------------------------------------
    def registrar_envio(self, campanha: str, rotulo: str,
                        validade_dias: int | None = None) -> str:
        """Registra um envio e devolve o token único dele.

        rotulo é o identificador que o operador escolhe (ex.: nome da
        empresa). Não guarde dado pessoal desnecessário no rótulo.
        """
        dados = self._campanha(campanha)
        token = secrets.token_urlsafe(24)
        criado = _agora(None)
        dados["envios"][_hash_token(token)] = {
            "rotulo": rotulo,
            "criado_em": criado.isoformat(),
            "expira_em": (criado + timedelta(days=validade_dias)).isoformat()
                         if validade_dias else None,
            "aberturas": 0,
            "primeira_abertura": None,
            "ultima_abertura": None,
        }
        self._salvar()
        return token

    @staticmethod
    def pixel_url(base_url: str, token: str) -> str:
        return f"{base_url.rstrip('/')}/pixel/{token}.gif"

    @classmethod
    def pixel_html(cls, base_url: str, token: str) -> str:
        """Snippet para o corpo HTML do e-mail, com divulgação no código."""
        return ("<!-- pixel de rastreio de abertura: medição transparente/"
                "consentida, sem IP nem fingerprint -->\n"
                f'<img src="{cls.pixel_url(base_url, token)}" width="1" '
                'height="1" alt="" aria-hidden="true" '
                'style="display:none">')

    # -- abertura -------------------------------------------------------
    def registrar_abertura(self, token: str,
                           quando: datetime | None = None) -> bool:
        """Registra abertura pelo token. Só data/hora e contagem.

        Token desconhecido ou expirado: devolve False e nada é gravado
        (o pixel é servido igual, sem revelar se o token existe).
        """
        quando = _agora(quando)
        alvo = _hash_token(token)
        for campanha in self._dados["campanhas"].values():
            envio = campanha["envios"].get(alvo)
            if envio is None:
                continue
            if envio["expira_em"] and quando > datetime.fromisoformat(
                    envio["expira_em"]):
                return False
            envio["aberturas"] += 1
            if envio["primeira_abertura"] is None:
                envio["primeira_abertura"] = quando.isoformat()
            envio["ultima_abertura"] = quando.isoformat()
            self._salvar()
            return True
        return False

    # -- relatório ------------------------------------------------------
    def relatorio(self, campanha: str) -> dict:
        dados = self._campanha(campanha)
        envios = list(dados["envios"].values())
        abertos = [e for e in envios if e["aberturas"] > 0]
        return {
            "campanha": campanha,
            "base_legal": dados["base_legal"],
            "envios": len(envios),
            "aberturas_unicas": len(abertos),
            "aberturas_totais": sum(e["aberturas"] for e in envios),
            "taxa_abertura": (len(abertos) / len(envios)) if envios else 0.0,
            "detalhe": [{"rotulo": e["rotulo"], "aberturas": e["aberturas"],
                         "primeira_abertura": e["primeira_abertura"],
                         "ultima_abertura": e["ultima_abertura"]}
                        for e in envios],
            "aviso": ("Abertura de pixel não é prova absoluta de leitura: "
                      "clientes podem bloquear imagens e proxies de "
                      "privacidade podem pré-carregar o pixel."),
        }

    def relatorio_markdown(self, campanha: str) -> str:
        r = self.relatorio(campanha)
        linhas = [
            f"# Rastreio de abertura — {r['campanha']}",
            "",
            f"- Base legal declarada: {r['base_legal']}",
            f"- Envios: {r['envios']}",
            f"- Aberturas únicas: {r['aberturas_unicas']} "
            f"({r['taxa_abertura']:.0%})",
            f"- Aberturas totais: {r['aberturas_totais']}",
            "",
            "| Rótulo | Aberturas | Primeira | Última |",
            "|---|---|---|---|",
        ]
        for e in r["detalhe"]:
            linhas.append(
                f"| {e['rotulo']} | {e['aberturas']} | "
                f"{e['primeira_abertura'] or '—'} | "
                f"{e['ultima_abertura'] or '—'} |")
        linhas += ["", f"> {r['aviso']}"]
        return "\n".join(linhas)

    # -- retenção -------------------------------------------------------
    def expurgar(self, dias: int, quando: datetime | None = None) -> int:
        """Apaga campanhas criadas há mais de `dias` (retenção curta)."""
        limite = _agora(quando) - timedelta(days=dias)
        velhas = [nome for nome, c in self._dados["campanhas"].items()
                  if datetime.fromisoformat(c["criada_em"]) < limite]
        for nome in velhas:
            del self._dados["campanhas"][nome]
        if velhas:
            self._salvar()
        return len(velhas)


def aplicacao_wsgi(registro: RegistroRastreio):
    """App WSGI que serve o pixel e registra a abertura.

    Não lê nem grava IP, user-agent ou qualquer fingerprint do pedido.
    Responde o mesmo GIF para token válido, inválido ou expirado.
    """
    def app(environ, start_response):
        caminho = environ.get("PATH_INFO", "")
        if caminho.startswith("/pixel/") and caminho.endswith(".gif"):
            token = caminho[len("/pixel/"):-len(".gif")]
            if token:
                registro.registrar_abertura(token)
            start_response("200 OK", [
                ("Content-Type", "image/gif"),
                ("Content-Length", str(len(PIXEL_GIF))),
                ("Cache-Control", "no-store, no-cache, must-revalidate"),
                ("Pragma", "no-cache"),
            ])
            return [b"" if environ.get("REQUEST_METHOD") == "HEAD"
                    else PIXEL_GIF]
        start_response("404 Not Found", [("Content-Type", "text/plain")])
        return [b"nao encontrado"]
    return app


def servir(registro: RegistroRastreio, host: str = "127.0.0.1",
           porta: int = 8765) -> None:
    """Sobe o servidor do pixel (stdlib). Exponha atrás de HTTPS próprio."""
    from wsgiref.simple_server import make_server
    with make_server(host, porta, aplicacao_wsgi(registro)) as httpd:
        httpd.serve_forever()
