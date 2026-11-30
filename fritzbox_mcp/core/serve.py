"""Run a server over stdio (default) or, for the gateway, over streamable HTTP.

MCP_TRANSPORT=stdio (default): what Claude Code starts on the PC. Nothing changes.
MCP_TRANSPORT=http: a container behind Context Forge. Then
 - MCP_HTTP_TOOLS=read (default): only tools annotated read_only_hint=True and not open_world_hint=True are
   served, minus the *_plan/*_apply/*_revert pipeline; every other tool is removed before the server starts, so a
   gateway client cannot reach any change, whatever the server's own switches say;
 - MCP_HTTP_TOOLS=all: every tool is served, the change pipeline included. The gateway is then the boundary
   (virtual servers and scoped tokens decide who reaches a write), and the server's own *_MCP_WRITE / *_MCP_DELETE
   switches still decide what an apply may do. Any other value refuses to start;
 - a per-request gate also refuses any tools/call outside that set and every method other than initialize, ping,
   tools/list and tools/call (resources, prompts, completion, logging), so something registered later is not served;
 - every HTTP request needs exactly one `Authorization: Bearer <MCP_HTTP_TOKEN>` header (at least 32 printable
   characters), compared in constant time; the server refuses to start without a valid token;
 - the Host header must be one of MCP_HTTP_ALLOWED_HOSTS (comma separated, e.g. "fritzbox-mcp:8000"), the SDK's
   DNS-rebinding check; the server refuses to start without it.
Settings: MCP_HTTP_HOST (default 0.0.0.0), MCP_HTTP_PORT (default 8000). The MCP endpoint is /mcp.

Deployment: plain HTTP. Never publish the port; the container belongs on the gateway's internal network only.
In read mode, give it its own read-only credentials where the app has them (e.g. a Viewer token), so the rule
holds even if this filter failed.
"""
import asyncio
import hmac
import json
import logging
import os
import sys

MIN_TOKEN = 32
# The change pipeline goes too, even where a step is itself read-only (a plan writes nothing, but it only exists to
# be applied): over the gateway a server answers questions and changes nothing.
PIPELINE = ("_plan", "_apply", "_revert")
ALLOWED_METHODS = {"initialize", "notifications/initialized", "ping", "tools/list", "tools/call"}
TOOL_MODES = ("read", "all")


class SetupError(SystemExit):
    pass


def _servable(t) -> bool:
    ann = t.annotations
    return (ann is not None and ann.read_only_hint is True and ann.open_world_hint is not True
            and not t.name.endswith(PIPELINE))


def read_only_tools(mcp) -> list[str]:
    """Remove every tool that may not be served over HTTP; return the names removed."""
    removed = []
    for t in asyncio.run(mcp.list_tools()):
        if not _servable(t):
            mcp.remove_tool(t.name)
            removed.append(t.name)
    return removed


def _gate(allowed: frozenset):
    """Per-request middleware: only the listed methods, and tools/call only for the tools served at start."""
    from mcp.shared.exceptions import MCPError
    from mcp.types import INVALID_PARAMS, METHOD_NOT_FOUND

    async def gate(ctx, call_next):
        if ctx.method not in ALLOWED_METHODS:
            raise MCPError(METHOD_NOT_FOUND, f"{ctx.method} is not served over the gateway")
        if ctx.method == "tools/call":
            name = (ctx.params or {}).get("name")
            if name not in allowed:
                raise MCPError(INVALID_PARAMS, f"tool {name!r} is not served over the gateway")
        return await call_next(ctx)
    return gate


def check_token(token: str) -> str:
    if len(token or "") < MIN_TOKEN:
        raise SetupError(f"MCP_HTTP_TOKEN must be set and at least {MIN_TOKEN} characters")
    if not token.isprintable() or any(c.isspace() for c in token):
        raise SetupError("MCP_HTTP_TOKEN contains whitespace or control characters (a CRLF env file?)")
    if len(set(token)) < 8:
        raise SetupError("MCP_HTTP_TOKEN is too repetitive; generate a random one")
    return token


class BearerAuth:
    """ASGI middleware: 401 unless the request carries exactly one Authorization header with the bearer token.
    Lifespan passes through; websockets are closed."""

    def __init__(self, app, token: str):
        self.app, self._want = app, check_token(token).encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":          # not used by streamable HTTP; never let one through
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] == "http":
            auth = [v for k, v in (scope.get("headers") or []) if k.lower() == b"authorization"]
            scheme, _, cred = (auth[0] if len(auth) == 1 else b"").partition(b" ")
            if not (scheme.lower() == b"bearer" and hmac.compare_digest(cred.strip(), self._want)):
                body = json.dumps({"error": "unauthorized"}).encode()
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


def tool_mode(env=os.environ) -> str:
    """MCP_HTTP_TOOLS: 'read' (default) or 'all'. Anything else stops the start, so a typo never widens or narrows silently."""
    mode = env.get("MCP_HTTP_TOOLS", "read")
    if mode not in TOOL_MODES:
        raise SetupError(f"MCP_HTTP_TOOLS must be read or all, not {mode!r}")
    return mode


def http_app(mcp, env=os.environ):
    """Build the authenticated HTTP app (read-only tools unless MCP_HTTP_TOOLS=all). Raises SetupError when a
    setting is missing or wrong."""
    from mcp.server.transport_security import TransportSecuritySettings

    token = check_token(env.get("MCP_HTTP_TOKEN", ""))
    hosts = [h.strip() for h in env.get("MCP_HTTP_ALLOWED_HOSTS", "").split(",") if h.strip()]
    if not hosts:
        raise SetupError("MCP_HTTP_ALLOWED_HOSTS must list the host names the gateway uses, e.g. fritzbox-mcp:8000")
    removed = read_only_tools(mcp) if tool_mode(env) == "read" else []
    allowed = frozenset(t.name for t in asyncio.run(mcp.list_tools()))
    mcp.middleware.append(_gate(allowed))
    logging.getLogger("mcp").setLevel(logging.WARNING)      # no per-request INFO lines in Docker logs / Loki
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=[])
    app = mcp.streamable_http_app(stateless_http=True, transport_security=security, host=env.get("MCP_HTTP_HOST", "0.0.0.0"))
    return BearerAuth(app, token), removed


def serve(mcp, name: str, env=os.environ) -> None:
    transport = env.get("MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        mcp.run("stdio")
        return
    if transport != "http":
        raise SetupError(f"MCP_TRANSPORT must be stdio or http, not {transport!r}")
    import uvicorn

    app, removed = http_app(mcp, env)
    left = [t.name for t in asyncio.run(mcp.list_tools())]
    mode = "read-only" if tool_mode(env) == "read" else "ALL tools (writes included)"
    print(f"{name}: http, {mode}; serving {len(left)} tools, removed {len(removed)}: {', '.join(removed) or 'none'}",
          file=sys.stderr)
    uvicorn.run(app, host=env.get("MCP_HTTP_HOST", "0.0.0.0"), port=int(env.get("MCP_HTTP_PORT", "8000")), log_level="warning")
