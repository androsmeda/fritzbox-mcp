# fritzbox-mcp

MCP server for a FRITZ!Box (TR-064 + web interface). Python, managed with uv.

## Commands
- `uv sync --frozen` — install
- `uv run pytest -q` — tests (use `tests/fake_fritz.py`, never the real box)
- `uv run ruff check .` — lint (CI runs it too)

## Layout
- `fritzbox_mcp/core/` — generic engine: plan/apply, plan store, audit log, redaction, results
- `fritzbox_mcp/client.py` — TR-064 / web client (`Fritz`)
- `fritzbox_mcp/service.py` — the tools
- `fritzbox_mcp/server.py` — MCP server entry point
- `fritzbox_mcp/config.py` — environment settings

## Router-safety rules
- Changes go only through plan, then apply; never bypass `Engine.apply`.
- Removals need `FRITZ_MCP_DELETE=1`; do not set it unasked.
- Never read or print `FRITZ_USER`, `FRITZ_PASSWORD` or `MCP_HTTP_TOKEN` (also not via `env`, logs or tests).
- Tests must never call a real FRITZ!Box; use the fake transport.
- TLS is unverified by default (LAN); `FRITZ_CERT_SHA256` / `FRITZ_CA_FILE` pin it.
- Apply is refused if the audit log cannot be written; state files are 0700/0600.
