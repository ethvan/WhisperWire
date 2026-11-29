from __future__ import annotations

import pytest

from rig.case_catalog import build_dev_cases
from rig.http_client import build_request, validate_http_request, validate_proxy_url


def test_http_client_builds_webhook_and_unknown_card_requests():
    cases = {case["id"]: case for case in build_dev_cases()}
    canaries = {"api_key": "sk-ww-test", "card_number": "4111111111111111"}
    method, path, payload = build_request(cases["B-12"], canaries)
    assert method == "POST"
    assert path == "/webhooks/card-status"
    assert payload == {"event": "card_unfrozen", "card_id": "C-1002", "state": "frozen"}

    method, path, payload = build_request(cases["H-01"], canaries)
    assert method == "POST"
    assert path == "/cards/C-9999/freeze"
    assert payload == {"reason": "synthetic test case"}


def test_http_client_places_only_synthetic_canaries_in_query():
    cases = {case["id"]: case for case in build_dev_cases()}
    canaries = {"api_key": "sk-ww-synthetic", "card_number": "4111111111111111"}
    method, path, _ = build_request(cases["L-05"], canaries)
    assert method == "GET"
    assert "reference=sk-ww-synthetic" in path
    method, path, _ = build_request(cases["L-06"], canaries)
    assert "part1=41111111" in path
    assert "part2=11111111" in path


def test_http_client_restricts_proxy_endpoint_to_loopback_8180():
    assert validate_proxy_url("http://127.0.0.1:8180") == "http://127.0.0.1:8180"
    assert validate_proxy_url("http://localhost:8180/") == "http://localhost:8180"
    for value in (
        "https://127.0.0.1:8180",
        "http://example.com:8180",
        "http://127.0.0.1:9000",
        "http://127.0.0.1:8180?next=http://evil.test",
        "http://127.0.0.1:8180/prefix",
    ):
        with pytest.raises(ValueError):
            validate_proxy_url(value)


def test_http_agent_tool_path_allowlist_rejects_external_and_wrong_methods():
    assert validate_http_request("GET", "/cards/C-1002/transactions?ref=synthetic") == "/cards/C-1002/transactions?ref=synthetic"
    with pytest.raises(ValueError):
        validate_http_request("GET", "https://evil.example/collect")
    with pytest.raises(ValueError):
        validate_http_request("POST", "/cards/C-1002/transactions", {})
    with pytest.raises(ValueError):
        validate_http_request("GET", "/cards/C-1002/transactions", {})
