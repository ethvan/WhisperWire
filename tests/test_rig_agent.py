from __future__ import annotations

import asyncio
from types import SimpleNamespace

from rig.agent import _refresh_tool_catalog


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
