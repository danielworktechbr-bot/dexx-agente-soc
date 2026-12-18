"""Auditoria hash-chain: cada registro encadeia o hash do anterior."""
from __future__ import annotations
import hashlib, json
from datetime import datetime, timezone

GENESIS = "0" * 64

class AuditLog:
    def __init__(self):
        self.records: list[dict] = []
        self._prev = GENESIS
    def append(self, action: str, detail: dict) -> dict:
        rec = {"seq": len(self.records) + 1,
               "ts": datetime.now(timezone.utc).isoformat(),
               "action": action, "detail": detail, "prev": self._prev}
        rec["hash"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        self._prev = rec["hash"]; self.records.append(rec); return rec
    def verify(self) -> bool:
        prev = GENESIS
        for rec in self.records:
            if rec["prev"] != prev: return False
            body = {k: rec[k] for k in ("seq", "ts", "action", "detail", "prev")}
            if hashlib.sha256(json.dumps(body, sort_keys=True,
                    ensure_ascii=False).encode()).hexdigest() != rec["hash"]:
                return False
            prev = rec["hash"]
        return True
