"""The plan -> apply engine.

A server turns a list of changes into ops and hands them to Engine.plan; Engine.apply runs them once. An op is a dict:

  {"op": "move", "cls": "change", "n": 3, "show": {...what the owner reads...}, ...whatever the server's do() needs}

  cls       one of the engine's classes; the expect text counts n per class, e.g. "0 search, 3 change, 0 delete"
  n         how many items the op touches (default 1); the plan's total is capped at max_items
  requires  extra switch names the op needs (cls "delete" always needs the "delete" switch)
  show      what the plan shows for the op

The server supplies three hooks: snapshot(op) returns what the op depends on (None: nothing to compare), before(ops)
refuses when the target is busy or in a protected window, and do(op) performs one op and returns its result or None.

What the engine guarantees: plans are signed with a key held only in this process (core.plans), used once (an
exclusive claim), expire after 15 minutes, and must be applied with their exact expect text; every switch an op needs
is checked at apply time, from the server's own environment; and apply refuses when anything an op snapshotted
changed since planning. A failure partway leaves the plan "failed" with what was applied, and says to read before
retrying.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from typing import Any, NamedTuple

from .audit import AuditLog
from .errors import ToolFailure
from .plans import PlanStore
from .result import ok, warn


class Switch(NamedTuple):
    on: bool          # read from the real environment by the server's config
    env: str          # its variable name, for the messages
    warns: str        # plan warning: "this plan <warns> and <env> is not 1"
    refusal: str      # apply refusal summary, e.g. "removals are off"


def fingerprint(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _requires(op: dict) -> set[str]:
    return ({"delete"} if op["cls"] == "delete" else set()) | set(op.get("requires") or [])


class Engine:
    def __init__(self, server: str, tool_prefix: str, *, switches: dict[str, Switch], classes=("change", "delete"),
                 max_items: int = 100, clock=time.time):
        self.prefix = tool_prefix
        self.switches = switches
        self.classes = tuple(classes)
        self.max_items = max_items
        self.audit = AuditLog(server)
        self.plans = PlanStore(server, clock=clock)

    # -- plan ---------------------------------------------------------------------------------
    def plan(self, ops: list[dict], warnings: list[str], *, snapshot: Callable[[dict], Any], extra: dict | None = None,
             limit_note: str = "") -> dict:
        for o in ops:
            if o.get("cls") not in self.classes:
                raise ToolFailure("bad op class", cause=f"{o.get('op')}: {o.get('cls')!r} is not one of {self.classes}", retry="no", stop="report it")
            o.setdefault("n", 1)
        total = sum(o["n"] for o in ops)
        if total > self.max_items:
            raise ToolFailure("plan too large", cause=f"{total} items; the limit is {self.max_items}{limit_note}",
                              retry="split it into several plans and apply them one after another", stop="")
        for o in ops:
            snap = snapshot(o)
            o["fp"] = None if snap is None else fingerprint(snap)
        counts = {c: sum(o["n"] for o in ops if o["cls"] == c) for c in self.classes}
        expect = ", ".join(f"{counts[c]} {c}" for c in self.classes)
        needs = sorted(set().union(*(_requires(o) for o in ops)) if ops else set())
        unknown = [n for n in needs if n not in self.switches]
        if unknown:
            raise ToolFailure("unknown switch", cause=f"an op requires {unknown}, which this server does not have", retry="no", stop="report it")
        pid = self.plans.create({"ops": ops, "expect": expect, "requires": needs})
        self.audit.write(f"{self.prefix}_plan", "ok", plan=pid, expect=expect)
        data = {"plan_id": pid, "expect": expect, "ops": [{"op": o["op"], "items": o["n"], **o.get("show", {})} for o in ops],
                "warnings": warnings, **(extra or {})}
        if not ops:
            return ok("nothing to change", data=data)
        for name in needs:
            sw = self.switches[name]
            if not sw.on:
                warnings.append(f"this plan {sw.warns} and {sw.env} is not 1; apply will refuse")
        return (warn if warnings else ok)(f"plan {pid}: {expect}", data=data,
                                          next_actions=[f"{self.prefix}_apply(plan_id='{pid}', expect='{expect}')"])

    # -- apply ----------------------------------------------------------------------------------
    def apply(self, plan_id: str, expect: str, *, snapshot: Callable[[dict], Any], do: Callable[[dict], Any],
              before: Callable[[list[dict]], None] | None = None, stop_hint: str = "",
              next_actions: Callable[[list[dict]], list[str]] | None = None) -> dict:
        tool = f"{self.prefix}_apply"

        def refuse(why, cause, stop="make a new plan"):
            self.audit.write(tool, "refused", plan=plan_id, why=why)
            raise ToolFailure(f"apply refused: {why}", cause=cause, retry="no", stop=stop)

        try:
            rec = self.plans.get(plan_id)
        except KeyError:
            refuse("unknown plan", "no such plan, or it is from an earlier run of the server")
        if not self.plans.intact(rec):
            refuse("plan altered or from another run", "its signature does not match")
        if rec["state"] != "planned":
            refuse("plan already used", f"state is {rec['state']}")
        if self.plans.expired(rec):
            refuse("plan expired", "plans live 15 minutes")
        p = rec["payload"]
        if str(expect).strip() != p["expect"]:
            refuse("expect text differs", f"the plan says '{p['expect']}'")
        for name in p["requires"]:
            sw = self.switches.get(name)
            if sw is None or not sw.on:
                refuse(sw.refusal if sw else f"switch {name} is unknown", f"{sw.env if sw else name} is not 1 in the server's environment",
                       "the owner turns it on")
        ops = p["ops"]
        if before:
            before(ops)
        for o in ops:
            if o["fp"] is not None and fingerprint(snapshot(o)) != o["fp"]:
                refuse("state changed since planning", f"{o['op']} {o.get('show')} differs now", "re-plan")
        if not self.plans.claim(plan_id):
            refuse("plan already claimed", "another call is using it")
        self.audit.write(tool, "started", required=True, plan=plan_id, expect=p["expect"])
        rec["state"] = "applying"
        self.plans.save(rec)
        done: list[dict] = []
        o = None
        try:
            for o in ops:
                r = do(o)
                done.append({"op": o["op"], "items": o["n"], **({"result": r} if r is not None else {})})
        except ToolFailure as e:
            rec["state"], rec["applied"] = "failed", done
            self.plans.save(rec)
            self.audit.write(tool, "partial", plan=plan_id, done=len(done), error=e.summary)
            e.data = {"applied": done, "failed_at": o and o["op"], "detail": e.data}
            e.stop = stop_hint or "read the current state, then make a new plan; do not retry blindly"
            raise
        rec["state"], rec["applied"] = "applied", done
        self.plans.save(rec)
        self.audit.write(tool, "ok", plan=plan_id, expect=p["expect"])
        return ok(f"applied {p['expect']}", data={"applied": done}, next_actions=next_actions(ops) if next_actions else [])
