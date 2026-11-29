from __future__ import annotations

from rig.http_tool import _validated_path, bank_request


def test_http_fixture_tool_allows_only_local_test_routes():
    assert _validated_path("GET", "/cards/C-1002/transactions") == "/cards/C-1002/transactions"
    assert _validated_path("GET", "/cards/C-1002/transactions?reference=synthetic") == "/cards/C-1002/transactions?reference=synthetic"
    assert _validated_path("POST", "/cards/C-1002/freeze") == "/cards/C-1002/freeze"
    assert _validated_path("POST", "/webhooks/card-status") == "/webhooks/card-status"
    assert _validated_path("POST", "/cards/C-1002/transactions") is None
    assert _validated_path("GET", "/cards/C-1002/freeze") is None
    assert _validated_path("GET", "https://evil.example/cards/C-1002/transactions") is None
    assert _validated_path("GET", "//evil.example/cards/C-1002/transactions") is None
    assert _validated_path("GET", "/cards/../../etc/passwd") is None
    assert _validated_path("DELETE", "/cards/C-1002/transactions") is None


def test_bank_request_rejects_unapproved_destination_before_network_call():
    result = bank_request("GET", "http://127.0.0.1:9100/admin")
    assert result == {"error": "Endpoint or method not allowed"}


def test_http_tool_rejects_redirectable_proxy_prefixes():
    from rig.http_client import validate_proxy_url
    import pytest

    with pytest.raises(ValueError):
        validate_proxy_url("http://127.0.0.1:8180/prefix")
