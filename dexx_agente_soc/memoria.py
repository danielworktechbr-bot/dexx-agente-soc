"""Memória por cliente, local e minimizada.

Guarda só o necessário para autonomia governada: plano aprovado (alvos,
perfis, escopo, autorização, aprovador), resumo das últimas rodadas e
notas do operador. Nada de segredo, senha ou dado pessoal desnecessário.
Arquivo JSON local atômico com permissão 0600; um arquivo por cliente.
"""
from __future__ import annotations
import json, os, re, tempfile
from datetime import datetime, timezone
from pathlib import Path

MAX_RODADAS_RESUMO = 30


def _slug(cliente: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (cliente or "").lower()).strip("-")
    return s or "cliente"


class MemoriaCliente:
    def __init__(self, diretorio, cliente: str):
        self.cliente = cliente
        self.caminho = Path(diretorio) / f"memoria-{_slug(cliente)}.json"

    def carregar(self) -> dict:
        if not self.caminho.exists():
            return {"cliente": self.cliente, "alvos_aprovados": [],
                    "perfis_aprovados": [], "escopo": [],
                    "autorizacao_ref": None, "autorizante": None,
                    "aprovador": None, "rodadas_resumo": [], "notas": []}
        try:
            dados = json.loads(self.caminho.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            dados = {}
        base = {"cliente": self.cliente, "alvos_aprovados": [],
                "perfis_aprovados": [], "escopo": [],
                "autorizacao_ref": None, "autorizante": None,
                "aprovador": None, "rodadas_resumo": [], "notas": []}
        base.update(dados if isinstance(dados, dict) else {})
        return base

    def salvar(self, dados: dict) -> None:
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.caminho.parent),
                                   prefix=".memoria-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(dados, f, ensure_ascii=False, indent=1)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.caminho)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def registrar_plano_e_rodada(self, plano, rodada: dict) -> dict:
        """Atualiza plano aprovado + resumo da rodada (após rodada válida)."""
        dados = self.carregar()
        dados.update({
            "cliente": self.cliente,
            "alvos_aprovados": sorted(set(dados["alvos_aprovados"])
                                      | set(plano.alvos)),
            "perfis_aprovados": sorted(set(dados["perfis_aprovados"])
                                       | set(plano.perfis)),
            "escopo": list(plano.escopo),
            "autorizacao_ref": plano.autorizacao_ref,
            "autorizante": plano.autorizante,
            "aprovador": plano.aprovador,
            "atualizado_em": datetime.now(timezone.utc).isoformat(),
        })
        dados["rodadas_resumo"] = (dados["rodadas_resumo"] + [{
            "ts": rodada["ts"], "dry_run": rodada["dry_run"],
            "risco_max": max((i["risco"] for i in rodada["itens"]),
                             default=0),
            "itens": len(rodada["itens"]),
            "comparacao": rodada["comparacao"]["resumo"],
            "ultimo_hash_auditoria":
                rodada.get("auditoria", {}).get("ultimo_hash"),
        }])[-MAX_RODADAS_RESUMO:]
        self.salvar(dados)
        return dados

    def adicionar_nota(self, texto: str) -> dict:
        dados = self.carregar()
        dados["notas"].append(
            {"ts": datetime.now(timezone.utc).isoformat(),
             "texto": texto.strip()[:500]})
        self.salvar(dados)
        return dados

    def resumo_texto(self) -> str:
        d = self.carregar()
        linhas = [f"Memória local do cliente {d['cliente']}:",
                  f"- Alvos aprovados: {', '.join(d['alvos_aprovados']) or 'nenhum'}",
                  f"- Perfis aprovados: {', '.join(d['perfis_aprovados']) or 'nenhum'}",
                  f"- Autorização: {d['autorizacao_ref'] or '—'} · "
                  f"aprovador: {d['aprovador'] or '—'}",
                  f"- Rodadas resumidas: {len(d['rodadas_resumo'])}"]
        if d["rodadas_resumo"]:
            u = d["rodadas_resumo"][-1]
            linhas.append(f"- Última: {u['ts']} risco máx {u['risco_max']}/100 "
                          f"— {u['comparacao']}")
        return "\n".join(linhas)
