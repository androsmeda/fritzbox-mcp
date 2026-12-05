"""Plan store. A plan is made by a read-only step and consumed once by the write step.

Integrity: every record is signed with an HMAC whose key lives only in this process's memory, so a file edited on
disk (by anyone, including the model) is refused, and so is a plan made by an earlier process. An exclusive lock file
makes "used once" atomic even for parallel calls.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from .audit import state_dir

TTL_S = 15 * 60
KEEP_DAYS = 14
_KEY = secrets.token_bytes(32)
SIGNED = ("id", "created", "state", "payload")


class PlanStore:
    def __init__(self, server: str, ttl: int = TTL_S, clock=time.time):
        self.dir = state_dir(server) / "plans"
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.dir, 0o700)
        self.ttl, self.clock = ttl, clock
        self._prune()

    def _prune(self) -> None:
        cutoff = time.time() - KEEP_DAYS * 86400
        for p in self.dir.glob("*"):
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink()
            except OSError:
                pass

    def _name(self, plan_id: str) -> str:
        if not plan_id.replace("-", "").isalnum():
            raise KeyError(plan_id)
        return plan_id

    def _path(self, plan_id: str) -> Path:
        return self.dir / f"{self._name(plan_id)}.json"

    @staticmethod
    def _mac(rec: dict) -> str:
        msg = json.dumps({k: rec.get(k) for k in SIGNED}, sort_keys=True, default=str).encode()
        return hmac.new(_KEY, msg, hashlib.sha256).hexdigest()

    def create(self, payload: dict) -> str:
        pid = "p" + time.strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)
        rec = {"id": pid, "created": self.clock(), "state": "planned", "payload": payload}
        self.save(rec)
        return pid

    def get(self, plan_id: str) -> dict:
        try:
            return json.loads(self._path(plan_id).read_text(encoding="utf-8"))
        except (OSError, KeyError, ValueError):
            raise KeyError(plan_id) from None

    def save(self, rec: dict) -> None:
        rec["mac"] = self._mac(rec)
        fd = os.open(self._path(rec["id"]), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(rec))

    def expired(self, rec: dict) -> bool:
        return self.clock() - rec["created"] > self.ttl

    def intact(self, rec: dict) -> bool:
        return hmac.compare_digest(str(rec.get("mac", "")), self._mac(rec))

    def claim(self, plan_id: str) -> bool:
        """True for exactly one caller, ever. The lock is never released: a plan is used once."""
        try:
            fd = os.open(self.dir / f"{self._name(plan_id)}.lock", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            return False
        os.close(fd)
        return True
