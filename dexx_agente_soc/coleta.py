"""Coleta autorizada de log de outra máquina (arquivo ou SCP).

Governança mantida, igual ao resto do agente: autorização escrita
(referência), autorizante, escopo exato (host precisa estar no
escopo), aprovação humana registrada e DRY-RUN por padrão — sem
`--executar` ele só mostra o comando SCP que rodaria. A execução usa
argv fixo montado por código (`shell=False`), autenticação por chave
(BatchMode, sem senha digitada/guardada) e checagem estrita da chave
do host. Host/usuário/caminho com metacaractere de shell bloqueia.

Alternativa sem rede: o operador da outra máquina exporta o arquivo
(ex.: `journalctl -o export > journal.txt`, copiar o access.log) e
entrega; aí é só `logs arquivo-entregue.log ...`. O agente nunca
coleta de máquina fora do escopo nem adivinha credencial.
"""
from __future__ import annotations
import hashlib, re, subprocess
from dataclasses import dataclass, field
from pathlib import Path
from .tools import Finding

_RE_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*"
                      r"[A-Za-z0-9])?$")
_RE_USUARIO = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_RE_CAMINHO = re.compile(r"^/[A-Za-z0-9_./@%+=:,~-]+$")


class ColetaBlocked(Exception):
    pass


@dataclass
class PlanoColeta:
    host: str
    usuario: str
    caminho_remoto: str
    destino_local: str
    autorizacao_ref: str
    autorizante: str
    escopo: list[str] = field(default_factory=list)
    aprovador: str = ""
    porta: int = 22


def validar_plano(plano: PlanoColeta) -> None:
    if not plano.autorizacao_ref.strip():
        raise ColetaBlocked("sem referência de autorização escrita, "
                            "coleta bloqueada")
    if not plano.autorizante.strip():
        raise ColetaBlocked("sem autorizante (dono da máquina), "
                            "coleta bloqueada")
    if not plano.aprovador.strip():
        raise ColetaBlocked("sem aprovação humana registrada, "
                            "coleta bloqueada")
    if plano.host not in plano.escopo:
        raise ColetaBlocked(
            f"host '{plano.host}' fora do escopo autorizado "
            f"{plano.escopo}; coleta bloqueada")
    if not _RE_HOST.match(plano.host) or ".." in plano.host:
        raise ColetaBlocked(f"host inválido: {plano.host!r}")
    if not _RE_USUARIO.match(plano.usuario):
        raise ColetaBlocked(f"usuário inválido: {plano.usuario!r}")
    if (not _RE_CAMINHO.match(plano.caminho_remoto)
            or ".." in plano.caminho_remoto.split("/")):
        raise ColetaBlocked(
            "caminho remoto deve ser absoluto e sem metacaractere/"
            f"'..': {plano.caminho_remoto!r}")
    if not (1 <= int(plano.porta) <= 65535):
        raise ColetaBlocked("porta SSH inválida")
    destino = Path(plano.destino_local).expanduser()
    if destino.suffix.lower() not in (".log", ".txt", ".gz"):
        raise ColetaBlocked("destino local deve ser arquivo "
                            ".log/.txt/.gz")


def comando_scp(plano: PlanoColeta) -> list[str]:
    validar_plano(plano)
    return ["scp", "-P", str(int(plano.porta)),
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=10",
            f"{plano.usuario}@{plano.host}:{plano.caminho_remoto}",
            str(Path(plano.destino_local).expanduser())]


def executar_coleta(agent, plano: PlanoColeta, executar: bool = False,
                    runner=None, timeout: float = 120.0) -> Finding:
    """Dry-run por padrão. Executando: SCP por chave, auditoria com
    SHA-256/tamanho do arquivo coletado (nunca o conteúdo)."""
    argv = comando_scp(plano)   # valida governança antes de tudo
    destino = Path(plano.destino_local).expanduser()
    base = {"perfil": "coleta-scp", "alvo": plano.host,
            "host": plano.host, "usuario": plano.usuario,
            "caminho_remoto": plano.caminho_remoto,
            "destino_local": str(destino),
            "autorizacao_ref": plano.autorizacao_ref,
            "autorizante": plano.autorizante,
            "aprovador": plano.aprovador, "dry_run": not executar}
    if not executar:
        agent.audit.append("coleta_scp_dry_run", base)
        return Finding(
            "logs", f"Coleta SCP planejada de {plano.host} (dry-run)",
            0,
            ["Nenhuma conexão feita. Com --executar rodaria exatamente:",
             " ".join(argv),
             "Autenticação por chave SSH do operador (BatchMode); "
             "senha nunca é pedida nem guardada pelo agente."],
            base,
            ["Conferir host/caminho/destino e repetir com --executar; "
             "depois analisar com o comando logs no arquivo coletado."])
    destino.parent.mkdir(parents=True, exist_ok=True)
    correr = runner or (lambda a, **kw: subprocess.run(
        a, shell=False, capture_output=True, text=True, **kw))
    try:
        resultado = correr(argv, timeout=timeout)
    except Exception as e:
        agent.audit.append("coleta_scp_erro",
                           {**base, "erro": f"{type(e).__name__}: {e}"})
        raise ColetaBlocked(f"SCP não executou: {e}")
    codigo = getattr(resultado, "returncode", 1)
    if codigo != 0 or not destino.is_file():
        erro = (getattr(resultado, "stderr", "") or "").strip()[:300]
        agent.audit.append("coleta_scp_erro",
                           {**base, "codigo": codigo, "erro": erro})
        raise ColetaBlocked(
            f"SCP falhou (código {codigo})"
            + (f": {erro}" if erro else "")
            + " — confira chave SSH/host/caminho; nada foi coletado.")
    dados = destino.read_bytes()
    evidencia = {**base, "bytes": len(dados),
                 "sha256": hashlib.sha256(dados).hexdigest()}
    agent.audit.append("coleta_scp_executada", evidencia)
    return Finding(
        "logs", f"Log coletado de {plano.host} via SCP", 0,
        [f"{len(dados)} bytes salvos em {destino} "
         f"(SHA-256 {evidencia['sha256'][:16]}…). Coleta dentro do "
         "escopo/autorização registrados na auditoria."],
        evidencia,
        [f"Analisar: logs {destino} --autorizacao-ref "
         f"{plano.autorizacao_ref} --aprovar \"{plano.aprovador}\""])
