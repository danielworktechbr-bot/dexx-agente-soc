"""Relatório assinado por hash (HMAC-SHA256 com chave local).

Honestidade: isto prova integridade e origem local do relatório (quem tem
a chave gerou; qualquer alteração quebra a verificação). NÃO é certificado
ICP-Brasil nem assinatura jurídica qualificada. A chave fica só na máquina
(arquivo 0600), nunca entra no relatório.
"""
from __future__ import annotations
import hashlib, hmac, os, secrets
from datetime import datetime, timezone
from pathlib import Path

MARCA = "--- ASSINATURA DEXX AGENTE SOC (HMAC-SHA256, chave local) ---"


def carregar_ou_criar_chave(caminho) -> bytes:
    p = Path(caminho)
    if p.exists():
        return bytes.fromhex(p.read_text(encoding="utf-8").strip())
    p.parent.mkdir(parents=True, exist_ok=True)
    chave = secrets.token_bytes(32)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(chave.hex())
    return chave


def assinar_relatorio(texto: str, chave: bytes,
                      agora: datetime | None = None) -> str:
    corpo = texto.rstrip("\n") + "\n"
    digest = hashlib.sha256(corpo.encode()).hexdigest()
    mac = hmac.new(chave, corpo.encode(), hashlib.sha256).hexdigest()
    ts = (agora or datetime.now(timezone.utc)).isoformat()
    return (corpo + f"\n{MARCA}\n"
            f"assinado_em: {ts}\n"
            f"sha256_conteudo: {digest}\n"
            f"hmac_sha256: {mac}\n"
            "verificacao: recalcular SHA-256 do conteúdo acima da marca "
            "e o HMAC com a chave local; divergência = relatório alterado\n")


def verificar_relatorio(texto_assinado: str, chave: bytes) -> dict:
    if MARCA not in texto_assinado:
        return {"valido": False, "motivo": "sem bloco de assinatura"}
    corpo, bloco = texto_assinado.split(MARCA, 1)
    corpo = corpo.rstrip("\n") + "\n"
    campos = {}
    for linha in bloco.splitlines():
        if ": " in linha:
            k, v = linha.split(": ", 1)
            campos[k.strip()] = v.strip()
    digest = hashlib.sha256(corpo.encode()).hexdigest()
    mac = hmac.new(chave, corpo.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(digest, campos.get("sha256_conteudo", "")):
        return {"valido": False, "motivo": "conteúdo alterado (SHA-256 diverge)"}
    if not hmac.compare_digest(mac, campos.get("hmac_sha256", "")):
        return {"valido": False, "motivo": "HMAC diverge (chave ou assinatura inválida)"}
    return {"valido": True, "motivo": "integridade e origem local conferem",
            "assinado_em": campos.get("assinado_em"),
            "sha256_conteudo": digest}
