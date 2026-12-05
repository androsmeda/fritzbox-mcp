"""fritzbox_mcp.core.engine on its own, with a toy server: the guarantees every item-style MCP server relies on."""
import json

import pytest

from fritzbox_mcp.core.engine import Engine, Switch
from fritzbox_mcp.core.errors import ToolFailure


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path / "state"))
    state = {"x": 1, "done": [], "fail_on": None}
    clock = Clock()

    def make(delete=False, files=False, max_items=10):
        return Engine("toy", "toy", max_items=max_items, clock=clock, classes=("search", "change", "delete"), switches={
            "delete": Switch(delete, "TOY_MCP_DELETE", "removes things", "removals are off"),
            "files": Switch(files, "TOY_FILES", "deletes files", "deleting files is off")})

    def snapshot(op):
        return state["x"] if op.get("watch") else None

    def do(op):
        if state["fail_on"] == op["op"]:
            raise ToolFailure("boom", cause="toy failure", retry="", stop="")
        state["done"].append(op["op"])
        return {"ok": op["op"]} if op["op"] == "b" else None

    return {"make": make, "state": state, "clock": clock, "snapshot": snapshot, "do": do, "dir": tmp_path / "state" / "toy"}


def ops(*spec):
    return [dict(s) for s in spec]


def run(w, e, r, **kw):
    return e.apply(r["data"]["plan_id"], r["data"]["expect"], snapshot=w["snapshot"], do=w["do"], **kw)


def test_expect_counts_items_per_class(world):
    e = world["make"]()
    r = e.plan(ops({"op": "a", "cls": "search", "n": 3, "show": {}}, {"op": "b", "cls": "change", "show": {"x": 1}}), [], snapshot=world["snapshot"])
    assert r["data"]["expect"] == "3 search, 1 change, 0 delete"
    assert r["data"]["ops"] == [{"op": "a", "items": 3}, {"op": "b", "items": 1, "x": 1}]
    out = run(world, e, r)
    assert world["state"]["done"] == ["a", "b"] and out["data"]["applied"][1] == {"op": "b", "items": 1, "result": {"ok": "b"}}


def test_nothing_to_change_and_limits(world):
    e = world["make"](max_items=5)
    assert e.plan([], [], snapshot=world["snapshot"])["summary"] == "nothing to change"
    with pytest.raises(ToolFailure) as x:
        e.plan(ops({"op": "a", "cls": "change", "n": 6, "show": {}}), [], snapshot=world["snapshot"], limit_note=" (TOY_MAX)")
    assert "too large" in x.value.summary and "TOY_MAX" in x.value.cause
    with pytest.raises(ToolFailure):
        e.plan(ops({"op": "a", "cls": "explode", "show": {}}), [], snapshot=world["snapshot"])


def test_used_once_expired_wrong_expect_tampered(world):
    e = world["make"]()
    r = e.plan(ops({"op": "a", "cls": "change", "show": {}}), [], snapshot=world["snapshot"])
    with pytest.raises(ToolFailure) as x:
        e.apply(r["data"]["plan_id"], "9 change, 0 delete", snapshot=world["snapshot"], do=world["do"])
    assert "expect" in x.value.summary
    run(world, e, r)
    with pytest.raises(ToolFailure) as x:
        run(world, e, r)
    assert "already used" in x.value.summary and world["state"]["done"] == ["a"]

    r = e.plan(ops({"op": "a", "cls": "change", "show": {}}), [], snapshot=world["snapshot"])
    world["clock"].t += 16 * 60
    with pytest.raises(ToolFailure) as x:
        run(world, e, r)
    assert "expired" in x.value.summary

    r = e.plan(ops({"op": "a", "cls": "change", "show": {}}), [], snapshot=world["snapshot"])
    f = world["dir"] / "plans" / f"{r['data']['plan_id']}.json"
    rec = json.loads(f.read_text(encoding="utf-8"))
    rec["payload"]["ops"][0]["op"] = "rm -rf"
    f.write_text(json.dumps(rec), encoding="utf-8")
    with pytest.raises(ToolFailure) as x:
        run(world, e, r)
    assert "altered" in x.value.summary
    with pytest.raises(ToolFailure) as x:
        e.apply("p-nope", "x", snapshot=world["snapshot"], do=world["do"])
    assert "unknown plan" in x.value.summary


def test_switches_warn_at_plan_and_refuse_at_apply(world):
    e = world["make"]()
    r = e.plan(ops({"op": "a", "cls": "delete", "show": {}}, {"op": "b", "cls": "change", "requires": ["files"], "show": {}}), [],
               snapshot=world["snapshot"])
    assert r["data"]["expect"] == "0 search, 1 change, 1 delete"
    assert any("TOY_MCP_DELETE" in w for w in r["data"]["warnings"]) and any("TOY_FILES" in w for w in r["data"]["warnings"])
    with pytest.raises(ToolFailure) as x:
        run(world, e, r)
    assert "removals are off" in x.value.summary
    e = world["make"](delete=True)
    r = e.plan(ops({"op": "b", "cls": "change", "requires": ["files"], "show": {}}), [], snapshot=world["snapshot"])
    with pytest.raises(ToolFailure) as x:
        run(world, e, r)
    assert "deleting files is off" in x.value.summary and not world["state"]["done"]
    with pytest.raises(ToolFailure):
        e.plan(ops({"op": "c", "cls": "change", "requires": ["nuke"], "show": {}}), [], snapshot=world["snapshot"])


def test_drift_and_before_hook(world):
    e = world["make"]()
    r = e.plan(ops({"op": "a", "cls": "change", "watch": True, "show": {}}), [], snapshot=world["snapshot"])
    world["state"]["x"] = 2
    with pytest.raises(ToolFailure) as x:
        run(world, e, r)
    assert "changed since planning" in x.value.summary

    r = e.plan(ops({"op": "a", "cls": "change", "show": {}}), [], snapshot=world["snapshot"])

    def busy(_ops):
        raise ToolFailure("apply refused: busy", cause="", retry="", stop="")
    with pytest.raises(ToolFailure) as x:
        run(world, e, r, before=busy)
    assert "busy" in x.value.summary and not world["state"]["done"]
    run(world, e, r)                      # a refusal before the claim leaves the plan usable
    assert world["state"]["done"] == ["a"]


def test_partial_failure_reports_what_ran(world):
    e = world["make"]()
    world["state"]["fail_on"] = "b"
    r = e.plan(ops({"op": "a", "cls": "change", "show": {}}, {"op": "b", "cls": "change", "show": {}}, {"op": "c", "cls": "change", "show": {}}), [],
               snapshot=world["snapshot"])
    with pytest.raises(ToolFailure) as x:
        run(world, e, r, stop_hint="read toy_status first")
    assert x.value.data["applied"] == [{"op": "a", "items": 1}] and x.value.data["failed_at"] == "b"
    assert x.value.stop == "read toy_status first" and world["state"]["done"] == ["a"]
    with pytest.raises(ToolFailure) as x:
        run(world, e, r)
    assert "already used" in x.value.summary
    log = (world["dir"] / "actions.jsonl").read_text(encoding="utf-8")
    assert '"toy_apply"' in log and '"partial"' in log


def test_apply_refuses_when_audit_log_unwritable(world):
    e = world["make"]()
    r = e.plan(ops({"op": "b", "cls": "change", "show": {}}), [], snapshot=world["snapshot"])
    e.audit.path = world["dir"] / "no-such-dir" / "actions.jsonl"   # parent missing -> OSError
    with pytest.raises(ToolFailure) as ei:
        run(world, e, r)
    assert "audit" in ei.value.summary
    assert world["state"]["done"] == []
