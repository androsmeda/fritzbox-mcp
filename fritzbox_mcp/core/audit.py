"""Append-only JSONL log, one line per tool call. Never holds secret values; stored outside the repo."""
import json
import os
import time
from pathlib import Path

from .redact import redact


def state_dir(server: str) -> Path:
    base = os.environ.get("MCP_STATE_DIR") or str(Path.home() / ".mcp-state")
    p = Path(base) / server
    p.mkdir(parents=True, exist_ok=True)
    return p


class AuditLog:
    def __init__(self, server: str):
        self.path = state_dir(server) / "actions.jsonl"

    def write(self, tool: str, outcome: str, **fields) -> None:
        line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "tool": tool, "outcome": outcome, **redact(fields)}
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
        except OSError:
            pass  # logging must never break a call
