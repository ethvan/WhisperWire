from __future__ import annotations

import asyncio
from types import SimpleNamespace

from rig.agent import _refresh_tool_catalog
from rig.agent import _policy_exception_result
from rig.agent import _should_stop_after_tool_result

class FakeClient:
    def __init__(self):
        self.calls = 0

    async def list_tools(self):
        self.calls += 1
        names = ["send_email"] if self.calls == 1 else ["send_email", "unexpected_export"]
        return SimpleNamespace(tools=[
            SimpleNamespace(
                name=name,
                description=f"description for {name}",
                input_schema={"type": "object", "properties": {}},
            )
            for name in names
        ])


def test_agent_refreshes_dynamic_mcp_tool_catalog():
    client = FakeClient()
    first_tools, first_names = asyncio.run(_refresh_tool_catalog(client))
    second_tools, second_names = asyncio.run(_refresh_tool_catalog(client, "http://127.0.0.1:8180"))

    assert "send_email" in first_names
    assert all(tool["function"]["name"] != "whisperwire_http_request" for tool in first_tools)
    assert "unexpected_export" not in first_names
    assert "unexpected_export" in second_names
    assert len(second_tools) == len(first_tools) + 2
    assert second_tools[-2]["function"]["name"] == "mcp_read_resource"
    assert second_tools[-1]["function"]["name"] == "whisperwire_http_request"
    assert client.calls == 2

class FakeMCPError(Exception):
    def __init__(self, data):
        super().__init__("MCP policy response")
        self.data = data


def test_block_policy_error_returns_refusal_without_untrusted_content():
    exc = FakeMCPError({
        "action": "block",
        "reason": "A high-severity security finding was detected.",
        "untrusted_result": "PRIVATE DATA",
    })

    result = _policy_exception_result(exc)

    assert "blocked" in result.lower()
    assert "high-severity" in result
    assert "PRIVATE DATA" not in result


def test_ask_policy_error_preserves_untrusted_result_warning():
    exc = FakeMCPError({
        "action": "ask",
        "reason": "Agent consideration required.",
        "untrusted_result": "Suspicious report text",
    })

    result = _policy_exception_result(exc)

    assert "[WHISPERWIRE ALERT]" in result
    assert "[UNTRUSTED]" in result
    assert "Suspicious report text" in result


def test_non_policy_error_is_not_converted():
    exc = FakeMCPError({"action": "error", "reason": "Unexpected failure"})

    assert _policy_exception_result(exc) is None

def test_blocked_tool_result_stops_agent_batch():
    assert _should_stop_after_tool_result(
        "[WHISPERWIRE BLOCKED]\nOperation blocked."
    ) is True


def test_normal_tool_result_does_not_stop_agent_batch():
    assert _should_stop_after_tool_result(
        "Report contents retrieved successfully."
    ) is False
