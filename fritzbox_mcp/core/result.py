"""One response shape for every tool: status, summary, next_actions, artifacts, data."""
from typing import Any


def _env(status: str, summary: str, next_actions=None, artifacts=None, data: Any = None) -> dict:
    out = {"status": status, "summary": summary, "next_actions": list(next_actions or []),
           "artifacts": list(artifacts or [])}
    if data is not None:
        out["data"] = data
    return out


def ok(summary, *, next_actions=None, artifacts=None, data=None) -> dict:
    return _env("success", summary, next_actions, artifacts, data)


def warn(summary, *, next_actions=None, artifacts=None, data=None) -> dict:
    return _env("warning", summary, next_actions, artifacts, data)


def err(summary, *, cause="", retry="", stop="", next_actions=None, data=None) -> dict:
    """An error always says what probably went wrong, whether a retry is safe, and when to stop."""
    d = {"cause": cause, "safe_retry": retry, "stop_when": stop}
    if data is not None:
        d["detail"] = data
    return _env("error", summary, next_actions, None, d)
