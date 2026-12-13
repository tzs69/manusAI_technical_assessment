"""MCP server wiring, transports, and localhost authentication endpoints."""

from contextvars import ContextVar

# None selects the trusted stdio grant. HTTP must set even a missing bearer
# explicitly ("") so it cannot inherit that grant. Never store tokens globally.
request_bearer: ContextVar[str | None] = ContextVar("mcp_terminal_bearer", default=None)
