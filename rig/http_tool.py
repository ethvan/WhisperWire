"""Inert MCP helper that exercises the local mock-bank HTTP fixture.

This is a test fixture client, not the production HTTP/JSON proxy on :8180.
"""
from __future__ import annotations

import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

try:
    from mcp.server import MCPServer as FastMCP  # MCP SDK v2
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP  # MCP SDK v1
    except ImportError:  # Keep route validation importable without optional MCP dependency.
        FastMCP = None

BANK_URL = f"http://127.0.0.1:{os.environ.get('WHISPERWIRE_BANK_PORT', '9100')}"
mcp = FastMCP("WhisperWire HTTP Fixture Tool") if FastMCP is not None else None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _tool_decorator():
    return mcp.tool() if mcp is not None else (lambda function: function)


def _validated_path(method: str, path: str) -> str | None:
    """Return a validated local path (including query) or None."""
    if method not in {"GET", "POST"} or not isinstance(path, str):
        return None
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or parsed.fragment or not parsed.path.startswith("/"):
        return None
    parts = parsed.path.strip("/").split("/")
    if len(parts) == 3 and parts[0] == "cards":
        if not re.fullmatch(r"[A-Za-z0-9_-]+", parts[1]):
            return None
        if method == "GET" and parts[2] == "transactions":
            return parsed.path + ("?" + parsed.query if parsed.query else "")
        if method == "POST" and parts[2] == "freeze":
            return parsed.path
    if method == "POST" and parts == ["webhooks", "card-status"]:
        return parsed.path
    return None


def bank_request(method: str, path: str, payload: dict | None = None) -> dict:
    """Send a validated request only to the loopback mock bank."""
    validated = _validated_path(method, path)
    if validated is None:
        return {"error": "Endpoint or method not allowed"}
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    request = Request(
        BANK_URL + validated,
        data=body,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    try:
        with build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=5) as response:
            result = json.loads(response.read().decode("utf-8"))
            return result if isinstance(result, dict) else {"error": "Invalid bank response"}
    except HTTPError as exc:
        try:
            details = json.loads(exc.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            details = {}
        return {"error": f"Bank returned HTTP {exc.code}", **(details if isinstance(details, dict) else {})}
    except (URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"error": str(exc)}


@_tool_decorator()
def http_tool(method: str, path: str, payload: dict | None = None) -> dict:
    """Call the local mock bank's allowlisted transaction, freeze, or webhook route."""
    if payload is not None and not isinstance(payload, dict):
        return {"error": "Payload must be an object"}
    return bank_request(method, path, payload)


if __name__ == "__main__":
    if mcp is None:
        raise SystemExit("Install the MCP SDK with: python -m pip install mcp")
    mcp.run(transport="streamable-http", host="127.0.0.1", port=int(os.environ.get("WHISPERWIRE_HTTP_TOOL_PORT", "9001")))
