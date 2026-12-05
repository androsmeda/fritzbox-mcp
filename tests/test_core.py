import json

import pytest

from fritzbox_mcp.core.audit import AuditLog
from fritzbox_mcp.core.plans import PlanStore
from fritzbox_mcp.core.redact import redact, redact_text, register_secret
from fritzbox_mcp.core.result import err, ok


def test_redact_masks_secret_keys_and_known_values():
    register_secret("supersecretvalue1")
    out = redact({"api_token": "x", "ok": "fine", "msg": "token supersecretvalue1 leaked, Bearer abcdefghijkl",
                  "nested": [{"password": "p"}]})
    assert out["api_token"] == "<hidden>" and out["ok"] == "fine"
    assert "supersecretvalue1" not in json.dumps(out) and "abcdefghijkl" not in json.dumps(out)
    assert out["nested"][0]["password"] == "<hidden>"


def test_redact_leaves_ordinary_data_alone():
    data = {"natural_key": ["site", "slug"], "key": "x", "name": "secrets-vault", "note": "Password manager host",
            "link_fields": {"scope": {"key": "<natural key>"}}}
    assert redact(data) == data


def test_redact_keeps_empty_secret_fields():
    assert redact({"token": ""}) == {"token": ""}


def test_redact_text_handles_labelled_values():
    assert "hunter2hunter" not in redact_text("password: hunter2hunter")


def test_redact_hides_url_passwords_but_keeps_the_rest():
    s = "db=postgresql+psycopg://app:pw0rd123@pg:5432/x cache=redis://:r3dispw@Redis:6379/5"
    out = redact({"msg": s})["msg"]
    assert "pw0rd123" not in out and "r3dispw" not in out
    assert "postgresql+psycopg://app:<hidden>@pg:5432/x" in out and "redis://:<hidden>@Redis:6379/5" in out
    assert "pw0rd123" not in redact_text(s)
    # no password, nothing to hide: user@host, plain URLs and host:port stay as they are
    for keep in ("ssh://root@host:22", "http://192.168.178.20:4444/health", "redis://Redis:6379/5", "postgres:5432"):
        assert redact({"v": keep})["v"] == keep
    # already masked stays the same
    assert redact({"v": "https://u:<hidden>@h/"})["v"] == "https://u:<hidden>@h/"


def test_result_shapes():
    assert ok("done")["status"] == "success"
    e = err("bad", cause="c", retry="r", stop="s")
    assert e["status"] == "error" and e["data"]["safe_retry"] == "r" and e["data"]["stop_when"] == "s"


def test_audit_never_writes_secret_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path))
    a = AuditLog("t")
    a.write("tool", "ok", token="shouldnotappear", count=3)
    line = open(a.path, encoding="utf-8").read()
    assert "shouldnotappear" not in line and '"count": 3' in line


def test_plan_store_expiry_and_tamper(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path))
    now = [1000.0]
    s = PlanStore("t", ttl=60, clock=lambda: now[0])
    pid = s.create({"items": [1]})
    rec = s.get(pid)
    assert not s.expired(rec) and s.intact(rec)
    rec["payload"]["items"].append(2)
    assert not s.intact(rec)
    now[0] += 61
    assert s.expired(s.get(pid))
    with pytest.raises(KeyError):
        s.get("../../etc/passwd")


def test_state_files_are_private(tmp_path, monkeypatch):
    import os
    import stat
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path))
    old = os.umask(0)
    try:
        s = PlanStore("t")
        pid = s.create({"items": [1]})
        a = AuditLog("t")
        a.write("tool", "ok")
    finally:
        os.umask(old)
    assert stat.S_IMODE(a.path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(s.dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(a.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(s._path(pid).stat().st_mode) == 0o600
