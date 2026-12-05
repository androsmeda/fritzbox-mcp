"""HTTP mode for the gateway: read-only tools only, bearer token, allowed hosts. stdio stays the default."""
import json

import pytest
from fake_fritz import PASSWORD as TOKEN
from fake_fritz import USER, FakeFritz
from starlette.testclient import TestClient

from fritzbox_mcp.config import Config
from fritzbox_mcp.core.serve import (
    BearerAuth,
    SetupError,
    http_app,
    read_only_tools,
    serve,
)
from fritzbox_mcp.server import build
from fritzbox_mcp.service import Service

GW = "Gw7tK2pQ9xVb4mN8rL3sH6cJ1dF5zY0aEu"   # the gateway's bearer token in these tests (36 chars)
HOST = "fritzbox-mcp:8000"
ENV = {"MCP_TRANSPORT": "http", "MCP_HTTP_TOKEN": GW, "MCP_HTTP_ALLOWED_HOSTS": HOST}
ACCEPT = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_STATE_DIR", str(tmp_path / "state"))
    svc = Service(Config(url="https://fritz.test:49443", user=USER, password=TOKEN, delete=True), transport=FakeFritz().transport)
    mcp, _ = build(svc)
    return mcp


def rpc(client, method, params=None, *, token=GW, host=HOST, id=1):
    headers = dict(ACCEPT, host=host)
    if token is not None:
        headers["authorization"] = f"Bearer {token}"
    return client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}})


def payload(resp):
    """The JSON-RPC message, from a JSON or an SSE body."""
    if resp.headers.get("content-type", "").startswith("application/json"):
        return resp.json()
    data = [line[5:].strip() for line in resp.text.splitlines() if line.startswith("data:")]
    return json.loads(data[-1])


def test_write_tools_are_removed(box):
    removed = read_only_tools(box)
    assert {"fritzbox_plan", "fritzbox_apply"} <= set(removed)
    import asyncio
    left = {t.name for t in asyncio.run(box.list_tools())}
    assert "fritzbox_status" in left and "fritzbox_hosts" in left
    assert not left & {"fritzbox_plan", "fritzbox_apply"}


def test_http_needs_a_long_token_and_allowed_hosts(box):
    with pytest.raises(SetupError):
        http_app(box, dict(ENV, MCP_HTTP_TOKEN="short"))
    with pytest.raises(SetupError):
        http_app(box, {k: v for k, v in ENV.items() if k != "MCP_HTTP_TOKEN"})
    with pytest.raises(SetupError):
        http_app(box, dict(ENV, MCP_HTTP_ALLOWED_HOSTS=" , "))
    with pytest.raises(SetupError):
        BearerAuth(lambda *a: None, "")


def test_unknown_transport_is_refused(box):
    with pytest.raises(SetupError):
        serve(box, "x", {"MCP_TRANSPORT": "sse"})


def test_stdio_is_the_default():
    class Fake:
        ran = None

        def run(self, transport):
            self.ran = transport
    f = Fake()
    serve(f, "x", {})
    assert f.ran == "stdio"


def test_requests_without_the_right_token_get_401(box):
    app, _ = http_app(box, ENV)
    with TestClient(app, base_url=f"http://{HOST}") as c:
        for tok in (None, "", GW[:-1], GW[::-1], GW + "x"):
            r = rpc(c, "tools/list", token=tok)
            assert r.status_code == 401, tok
            assert "fritzbox_" not in r.text


def test_wrong_host_is_refused(box):
    app, _ = http_app(box, ENV)
    with TestClient(app, base_url="http://evil.example") as c:
        r = rpc(c, "tools/list", host="evil.example")
        assert r.status_code == 421


def test_gateway_sees_only_read_tools_and_they_work(box):
    app, removed = http_app(box, ENV)
    assert "fritzbox_apply" in removed
    with TestClient(app, base_url=f"http://{HOST}") as c:
        init = rpc(c, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                     "clientInfo": {"name": "test", "version": "1"}})
        assert init.status_code == 200, init.text
        tools = payload(rpc(c, "tools/list", id=2))["result"]["tools"]
        names = {t["name"] for t in tools}
        assert "fritzbox_status" in names and not names & {"fritzbox_plan", "fritzbox_apply"}
        assert all(t["annotations"]["readOnlyHint"] is True for t in tools)
        out = payload(rpc(c, "tools/call", {"name": "fritzbox_status", "arguments": {}}, id=3))
        assert "FRITZ!Box 5590 Fiber" in json.dumps(out) and TOKEN not in json.dumps(out)
        refused = payload(rpc(c, "tools/call", {"name": "fritzbox_apply", "arguments": {"plan_id": "x", "expect": "x"}}, id=4))
        assert "error" in refused or refused.get("result", {}).get("isError") is True


def _mini():
    """A throwaway server: one read tool, one read-only open-world tool, one read-annotated plan, one unannotated tool."""
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations
    m = MCPServer("mini")
    m.tool(name="x_get", annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False))(lambda: "ok")
    m.tool(name="x_search_web", annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True))(lambda: "web")
    m.tool(name="x_plan", annotations=ToolAnnotations(read_only_hint=True))(lambda: "plan")
    m.tool(name="x_change")(lambda: "CHANGED-RAN")
    return m


def test_unannotated_open_world_and_pipeline_tools_are_removed():
    removed = set(read_only_tools(_mini()))
    assert removed == {"x_search_web", "x_plan", "x_change"}


def test_bad_tokens_are_refused_at_start(box):
    for bad in (GW + "\r", "a" * 40, GW[:16] + " " + GW[16:], GW[:20] + "\x00" + GW[20:]):
        with pytest.raises(SetupError):
            http_app(box, dict(ENV, MCP_HTTP_TOKEN=bad))


def test_auth_header_rules(box):
    app, _ = http_app(box, ENV)
    with TestClient(app, base_url=f"http://{HOST}") as c:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        lower = dict(ACCEPT, host=HOST, authorization=f"bearer {GW}")
        assert c.post("/mcp", headers=lower, json=body).status_code == 200
        two = [("host", HOST), ("accept", ACCEPT["accept"]), ("content-type", "application/json"),
               ("authorization", "Bearer wrong"), ("authorization", f"Bearer {GW}")]
        assert c.post("/mcp", headers=two, json=body).status_code == 401
        assert c.get("/", headers={"host": HOST}).status_code == 401
        origin = dict(ACCEPT, host=HOST, authorization=f"Bearer {GW}", origin="http://evil.example")
        assert c.post("/mcp", headers=origin, json=body).status_code == 403


def test_websocket_is_closed(box):
    from starlette.websockets import WebSocketDisconnect
    app, _ = http_app(box, ENV)
    with TestClient(app, base_url=f"http://{HOST}") as c:
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/mcp", headers={"authorization": f"Bearer {GW}"}):
                pass


def test_gate_refuses_later_tools_and_other_methods():
    from mcp.types import ToolAnnotations
    m = _mini()
    app, _ = http_app(m, ENV)
    m.tool(name="x_late", annotations=ToolAnnotations(read_only_hint=True))(lambda: "LATE-RAN")   # registered after start
    with TestClient(app, base_url=f"http://{HOST}") as c:
        assert "ok" in json.dumps(payload(rpc(c, "tools/call", {"name": "x_get", "arguments": {}})))
        for name in ("x_late", "x_plan", "x_change"):
            out = payload(rpc(c, "tools/call", {"name": name, "arguments": {}}, id=2))
            assert "error" in out, (name, out)
            assert "LATE-RAN" not in json.dumps(out) and "CHANGED-RAN" not in json.dumps(out)
        for method in ("resources/list", "prompts/list", "logging/setLevel"):
            out = payload(rpc(c, method, {"level": "debug"} if method.startswith("logging") else {}, id=3))
            assert "error" in out, (method, out)


def test_fritzbox_plan_cannot_be_called_over_http(box):
    app, removed = http_app(box, ENV)
    assert "fritzbox_plan" in removed
    with TestClient(app, base_url=f"http://{HOST}") as c:
        out = payload(rpc(c, "tools/call", {"name": "fritzbox_plan", "arguments": {"changes": []}}))
        assert "error" in out or out.get("result", {}).get("isError") is True


def test_http_branch_starts_uvicorn_without_printing_tokens(box, monkeypatch, capsys):
    import uvicorn
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, host, port, log_level: seen.update(host=host, port=port))
    serve(box, "fritzbox-mcp", dict(ENV, MCP_HTTP_PORT="8123"))
    err = capsys.readouterr().err
    assert seen == {"host": "0.0.0.0", "port": 8123}
    assert "read-only" in err and "fritzbox_apply" in err
    assert GW not in err and TOKEN not in err


# -- MCP_HTTP_TOOLS=all: the gateway is the boundary ------------------------------------------------------------------
ALL = dict(ENV, MCP_HTTP_TOOLS="all")


def test_all_mode_serves_every_tool_and_the_pipeline():
    m = _mini()
    app, removed = http_app(m, ALL)
    assert removed == []
    with TestClient(app, base_url=f"http://{HOST}") as c:
        names = {t["name"] for t in payload(rpc(c, "tools/list"))["result"]["tools"]}
        assert names == {"x_get", "x_search_web", "x_plan", "x_change"}
        assert "CHANGED-RAN" in json.dumps(payload(rpc(c, "tools/call", {"name": "x_change", "arguments": {}}, id=2)))


def test_all_mode_keeps_the_gate_and_the_auth():
    from mcp.types import ToolAnnotations
    m = _mini()
    app, _ = http_app(m, ALL)
    m.tool(name="x_late", annotations=ToolAnnotations(read_only_hint=True))(lambda: "LATE-RAN")
    with TestClient(app, base_url=f"http://{HOST}") as c:
        assert rpc(c, "tools/list", token=None).status_code == 401
        assert rpc(c, "tools/list", token=GW[::-1]).status_code == 401
        late = payload(rpc(c, "tools/call", {"name": "x_late", "arguments": {}}))
        assert "error" in late and "LATE-RAN" not in json.dumps(late)
        for method in ("resources/list", "prompts/list"):
            assert "error" in payload(rpc(c, method, id=2)), method


def test_fritzbox_in_all_mode_lists_plan_and_apply(box):
    app, removed = http_app(box, ALL)
    assert removed == []
    with TestClient(app, base_url=f"http://{HOST}") as c:
        names = {t["name"] for t in payload(rpc(c, "tools/list"))["result"]["tools"]}
        assert {"fritzbox_status", "fritzbox_plan", "fritzbox_apply"} <= names


def test_read_is_the_default_and_explicit_read_matches(box):
    assert set(read_only_tools(_mini())) == set(http_app(_mini(), dict(ENV, MCP_HTTP_TOOLS="read"))[1])
    assert set(http_app(_mini(), ENV)[1]) == {"x_search_web", "x_plan", "x_change"}


@pytest.mark.parametrize("bad", ["", "ALL", "write", "all ", "yes"])
def test_unknown_tool_mode_is_refused(bad):
    with pytest.raises(SetupError):
        http_app(_mini(), dict(ENV, MCP_HTTP_TOOLS=bad))


def test_all_mode_says_so_at_start(box, monkeypatch, capsys):
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    serve(box, "fritzbox-mcp", ALL)
    err = capsys.readouterr().err
    assert "ALL tools" in err and "removed 0" in err and GW not in err
