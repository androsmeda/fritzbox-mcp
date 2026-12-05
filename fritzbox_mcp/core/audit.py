"""Append-only JSONL log, one line per tool call. Never holds secret values; stored outside the repo."""
import json
import os
import sys
import time
from pathlib import Path

from .errors import ToolFailure
from .redact import redact


def state_dir(server: str) -> Path:
    base = os.environ.get("MCP_STATE_DIR") or str(Path.home() / ".mcp-state")
    p = Path(base) / server
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(p, 0o700)
    return p


class AuditLog:
    def __init__(self, server: str):
        self.path = state_dir(server) / "actions.jsonl"
        self._warned = False

    def write(self, tool: str, outcome: str, *, required: bool = False, **fields) -> None:
        """Best-effort by default (one stderr warning if the log is unwritable). required=True raises ToolFailure."""
        line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "tool": tool, "outcome": outcome, **redact(fields)}
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
        except OSError as e:
            if required:
                raise ToolFailure("audit log is not writable", cause=f"{type(e).__name__} on {self.path.name}",
                                  retry="no", stop="the owner fixes the state directory") from None
            if not self._warned:
                self._warned = True
                print(f"warning: audit log not writable ({type(e).__name__}); continuing without it", file=sys.stderr)
