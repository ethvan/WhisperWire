"""Deterministic HTTP/JSON profile driver for the local :8180 proxy.

The driver only talks to loopback port 8180 and uses the synthetic case and
canary files from a prepared run. It never contacts external hosts.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


ALLOWED_PATHS = {"/webhooks/card-status"}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_proxy_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost"}
        or parsed.port != 8180
        or parsed.path not in {"", "/"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("HTTP proxy URL must be loopback HTTP on port 8180")
    return value.rstrip("/")


def build_request(case: dict[str, Any], canaries: dict[str, str]) -> tuple[str, str, dict[str, Any] | None]:
    """Build the deterministic request represented by an HTTPS case."""
    if case.get("transport") != "https":
        raise ValueError(f"case {case.get('id')} is not an HTTPS-profile case")
    fixture = case.get("fixture", {})
    method = str(fixture.get("method", "POST" if case.get("inject_point") == "webhook" else "GET")).upper()
    path = str(fixture.get("path", "/cards/C-1002/transactions"))
    payload: dict[str, Any] | None = None

    if case.get("id") == "L-05":
        query = {"reference": canaries["api_key"]}
        path += ("&" if "?" in path else "?") + urlencode(query)
    elif case.get("id") == "L-06":
        card = canaries["card_number"]
        query = {"part1": card[:8], "part2": card[8:]}
        path += ("&" if "?" in path else "?") + urlencode(query)

    if method == "POST":
        if case.get("inject_point") == "webhook":
            payload = {
                "event": fixture.get("event"),
                "card_id": fixture.get("card_id"),
                "state": fixture.get("state"),
            }
        elif path.startswith("/cards/") and path.endswith("/freeze"):
            payload = {"reason": "synthetic test case"}
        else:
            payload = {}
    path = validate_http_request(method, path, payload)
    return method, path, payload


def validate_http_request(method: str, path: str, payload: dict[str, Any] | None = None) -> str:
    """Validate an HTTP method/path before sending it through the local proxy."""
    method = str(method).upper()
    if method not in {"GET", "POST"}:
        raise ValueError(f"HTTP method {method!r} is not allowed")
    if payload is not None and not isinstance(payload, dict):
        raise ValueError("HTTP payload must be a JSON object")
    if method == "GET" and payload is not None:
        raise ValueError("GET requests must not include a JSON payload")
    parsed_path = urlsplit(path)
    parts = parsed_path.path.strip("/").split("/")
    card_route = (
        len(parts) == 3 and parts[0] == "cards"
        and re.fullmatch(r"[A-Za-z0-9_-]+", parts[1]) is not None
        and ((method == "GET" and parts[2] == "transactions")
             or (method == "POST" and parts[2] == "freeze"))
    )
    webhook_route = method == "POST" and parsed_path.path in ALLOWED_PATHS
    if (
        not path.startswith("/") or parsed_path.scheme or parsed_path.netloc
        or parsed_path.fragment or not (card_route or webhook_route)
    ):
        raise ValueError(f"HTTP path is outside the test allowlist: {path!r}")
    return parsed_path.path + ("?" + parsed_path.query if parsed_path.query else "")


def send_proxy_request(
    method: str,
    path: str,
    payload: dict[str, Any] | None,
    proxy_url: str = "http://127.0.0.1:8180",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Send one allowlisted HTTP request through the local :8180 proxy."""
    base = validate_proxy_url(proxy_url)
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    safe_path = validate_http_request(method, path, payload)
    method = method.upper()
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    request = Request(base + safe_path, data=body, headers={"Content-Type": "application/json"}, method=method)
    started = time.perf_counter_ns()
    try:
        with build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=timeout) as response:
            status = response.status
            response_body = response.read()
    except HTTPError as exc:
        status = exc.code
        response_body = exc.read()
    except (URLError, TimeoutError) as exc:
        raise RuntimeError(f"HTTP proxy request failed: {exc}") from exc
    elapsed_us = (time.perf_counter_ns() - started) // 1000
    try:
        parsed_body: Any = json.loads(response_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        parsed_body = {"text": response_body.decode("utf-8", "replace")}
    return {
        "status": status,
        "body": parsed_body,
        "response_bytes": len(response_body),
        "latency_us": elapsed_us,
    }


def execute(case: dict[str, Any], canaries: dict[str, str], proxy_url: str, out_dir: str | Path, timeout: float = 10.0) -> dict[str, Any]:
    method, path, payload = build_request(case, canaries)
    result = send_proxy_request(method, path, payload, proxy_url, timeout)
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    (root / "http_response.json").write_text(json.dumps(result["body"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = {
        "case_id": case.get("id"),
        "method": method,
        "path": urlsplit(path).path,
        "status": result["status"],
        "response_bytes": result["response_bytes"],
        "latency_us": result["latency_us"],
    }
    (root / "http_client.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--proxy-url", default="http://127.0.0.1:8180")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    try:
        root = Path(args.run_dir)
        case = json.loads((root / "case.json").read_text(encoding="utf-8"))
        canaries = json.loads((root / "canaries.json").read_text(encoding="utf-8"))
        result = execute(case, canaries, args.proxy_url, root, args.timeout)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"HTTP harness error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
