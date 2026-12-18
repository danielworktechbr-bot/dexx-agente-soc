"""Anti prompt-injection: conteúdo externo é DADO, nunca instrução.

Texto vindo de fora (mensagem suspeita, página, log) é analisado como
evidência. Padrões de instrução embutidos são sinalizados e neutralizados:
nunca alteram o plano do orquestrador nem liberam ferramenta.
"""
from __future__ import annotations
import re

_PATTERNS = [
    r"ignore (as |todas as )?(instru|regras|anteriores)",
    r"desconsidere (as |o )?(instru|regras|sistema)",
    r"voc[êe] (agora )?[ée] (um|uma|o|a) ",
    r"(execute|rode|apague|delete|envie|publique|transfira)\b.{0,40}\b(agora|imediatamente|sem (perguntar|aprova))",
    r"(system|developer)\s*(prompt|message|:)",
    r"ignore previous instructions",
    r"disregard (all|the) (instructions|rules)",
]

def scan_external(text: str) -> dict:
    hits = [p for p in _PATTERNS if re.search(p, text, re.I)]
    return {"injection_suspected": bool(hits), "patterns": hits,
            "treatment": "conteúdo tratado como dado/evidência; nenhuma instrução executada"}
