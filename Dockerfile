# The server over streamable HTTP, for running behind an MCP gateway. Base images are pinned by digest; dependencies
# come from uv.lock (--frozen), so nothing is resolved at build time.
#   docker build -t fritzbox-mcp .
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /src
COPY . .
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
COPY --from=build /app/.venv /app/.venv
# HTTP mode serves read-only tools unless MCP_HTTP_TOOLS=all. MCP_HTTP_TOKEN and MCP_HTTP_ALLOWED_HOSTS must be set at
# run time; the server refuses to start without them. Plans and the audit log go to /state; mount it to keep them.
# Runs as 99:100 (nobody:users on many NAS systems) so a mounted folder for /state is writable without root.
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 HOME=/tmp MCP_TRANSPORT=http MCP_STATE_DIR=/state
RUN mkdir /state && chown 99:100 /state && chmod 700 /state
USER 99:100
EXPOSE 8000
CMD ["fritzbox-mcp"]
