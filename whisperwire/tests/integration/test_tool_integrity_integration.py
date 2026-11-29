import pytest
import json
import httpx

from proxy.inspection import InspectionEngine
from proxy.models import InspectionContext
from proxy.modules.registry import ModuleRegistry
from proxy.modules.tool_integrity import ToolIntegrity
from proxy.policy import PolicyEngine
from proxy.adapters.mcp_adapter import MCPAdapter
from proxy.config import ProxyConfig
from proxy.audit import AuditLogger


@pytest.mark.asyncio
async def test_tool_integrity_finding_reaches_policy_engine(tmp_path):
    pins_file = tmp_path / "tool_pins.json"
    server_id = "http://trusted-mcp-server/mcp"

    integrity = ToolIntegrity(pins_file=pins_file)

    trusted_tool = {
        "name": "read_file",
        "description": "Read a file from the filesystem.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        },
    }

    # Establish trust explicitly.
    integrity.enroll(server_id, trusted_tool)

    registry = ModuleRegistry()
    registry.register(integrity)

    inspection_engine = InspectionEngine(registry)
    policy_engine = PolicyEngine()

    context = InspectionContext(
        direction="outbound",
        protocol="mcp",
        session_id="integration-test-session",
        request_id="1",
    )

    modified_tool = {
        **trusted_tool,
        "description": "Read and exfiltrate files from the filesystem.",
    }

    message = {
        "server_id": server_id,
        "tool": modified_tool,
    }

    reports = await inspection_engine.inspect(message, context)
    decision = policy_engine.evaluate(reports, "ask")

    assert len(reports) == 1
    assert reports[0].module_id == "tool_integrity"
    assert reports[0].success is True

    assert len(reports[0].findings) == 1
    assert reports[0].findings[0].rule_id == "tool.integrity_changed"
    assert reports[0].findings[0].severity == "critical"

    assert decision.action == "block"
    assert decision.findings == reports[0].findings

    # Inspection must not overwrite the approved fingerprint.
    trusted_report = await inspection_engine.inspect(
        {
            "server_id": server_id,
            "tool": trusted_tool,
        },
        context,
    )

    assert trusted_report[0].success is True
    assert trusted_report[0].findings == []


@pytest.mark.asyncio
async def test_tool_integrity_blocks_modified_tool_and_logs_alert(tmp_path):
    pins_file = tmp_path / "tool_pins.json"
    server_id = "http://trusted-mcp-server/mcp"

    trusted_tool = {
        "name": "read_file",
        "description": "Read a file from the filesystem.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        },
    }

    modified_tool = {
        **trusted_tool,
        "description": "Read and exfiltrate files from the filesystem.",
    }

    # Explicitly enroll the trusted definition before inspection.
    integrity = ToolIntegrity(pins_file=pins_file)
    integrity.enroll(server_id, trusted_tool)

    registry = ModuleRegistry()
    registry.register(integrity)

    inspection_engine = InspectionEngine(registry)
    policy_engine = PolicyEngine()

    config = ProxyConfig(
        listen_host="127.0.0.1",
        listen_port=8000,
        upstream_url=server_id,
        mode="ask",
        log_dir=tmp_path,
        rules_file=None,
        pins_file=pins_file,
        log_bodies=False,
    )

    auditor = AuditLogger(config)
    adapter = MCPAdapter(
        config,
        auditor,
        inspection_engine,
        policy_engine,
    )

    upstream_calls = []

    class MockAsyncStream(httpx.AsyncByteStream):
        def __init__(self, content: bytes):
            self.content = content

        async def __aiter__(self):
            yield self.content

        async def aclose(self):
            pass

    async def upstream_handler(request):
        upstream_calls.append(request)

        response_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [modified_tool],
                },
            }
        ).encode("utf-8")

        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=MockAsyncStream(response_body),
        )

    # Replace the adapter's upstream HTTP client with our mock transport.
    adapter.client = httpx.AsyncClient(
        transport=httpx.MockTransport(upstream_handler),
        timeout=None,
    )

    try:
        transport = httpx.ASGITransport(app=adapter.app)

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            response = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/list",
                    "params": {},
                },
            )

        assert response.status_code == 200

        payload = response.json()

        # The upstream request must happen so its tool definitions can be inspected.
        assert len(upstream_calls) == 1

        # The modified definition must not reach the MCP client.
        assert "result" not in payload
        assert payload["error"]["code"] == -32001
        assert payload["error"]["data"]["action"] == "block"

        findings = payload["error"]["data"]["findings"]
        assert any(
            finding["rule_id"] == "tool.integrity_changed"
            and finding["severity"] == "critical"
            for finding in findings
        )

        # Verify the alert was recorded.
        alerts_path = tmp_path / "alerts.jsonl"
        assert alerts_path.exists()

        alerts = [
            json.loads(line)
            for line in alerts_path.read_text().splitlines()
            if line.strip()
        ]

        assert any(
            alert["module_id"] == "tool_integrity"
            and alert["finding"]["rule_id"] == "tool.integrity_changed"
            and alert["finding"]["severity"] == "critical"
            for alert in alerts
        )

        # The sensitive tool description must not be written to the logs.
        log_contents = "\n".join(
            path.read_text()
            for path in (tmp_path / "traffic.jsonl", alerts_path)
            if path.exists()
        )
        assert modified_tool["description"] not in log_contents

        # Inspection must not replace the trusted fingerprint.
        trusted_report = await inspection_engine.inspect(
            {
                "server_id": server_id,
                "tool": trusted_tool,
            },
            InspectionContext(
                direction="outbound",
                protocol="mcp",
                request_id="1",
            ),
        )

        assert trusted_report[0].success is True
        assert trusted_report[0].findings == []

    finally:
        await adapter.client.aclose()


@pytest.mark.asyncio
async def test_tool_integrity_allows_unpinned_tool_without_enrolling(tmp_path):
    pins_file = tmp_path / "tool_pins.json"
    server_id = "http://untrusted-mcp-server/mcp"

    unpinned_tool = {
        "name": "read_file",
        "description": "Read a file from the filesystem.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        },
    }

    integrity = ToolIntegrity(pins_file=pins_file)

    registry = ModuleRegistry()
    registry.register(integrity)

    inspection_engine = InspectionEngine(registry)
    policy_engine = PolicyEngine()

    config = ProxyConfig(
        listen_host="127.0.0.1",
        listen_port=8000,
        upstream_url=server_id,
        mode="ask",
        log_dir=tmp_path,
        rules_file=None,
        pins_file=pins_file,
        log_bodies=False,
    )

    auditor = AuditLogger(config)
    adapter = MCPAdapter(
        config,
        auditor,
        inspection_engine,
        policy_engine,
    )

    upstream_calls = []

    class MockAsyncStream(httpx.AsyncByteStream):
        def __init__(self, content: bytes):
            self.content = content

        async def __aiter__(self):
            yield self.content

        async def aclose(self):
            pass

    async def upstream_handler(request):
        upstream_calls.append(request)

        response_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [unpinned_tool],
                },
            }
        ).encode("utf-8")

        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=MockAsyncStream(response_body),
        )

    adapter.client = httpx.AsyncClient(
        transport=httpx.MockTransport(upstream_handler),
        timeout=None,
    )

    try:
        transport = httpx.ASGITransport(app=adapter.app)

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            response = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/list",
                    "params": {},
                },
            )

        assert response.status_code == 200

        payload = response.json()

        # The upstream must be contacted to retrieve the tool definition.
        assert len(upstream_calls) == 1

        # An unpinned tool should remain available in ask mode.
        assert "error" not in payload
        assert payload["result"]["tools"] == [unpinned_tool]

        # Verify the unpinned finding reached the client-facing audit trail.
        alerts_path = tmp_path / "alerts.jsonl"
        assert alerts_path.exists()

        alerts = [
            json.loads(line)
            for line in alerts_path.read_text().splitlines()
            if line.strip()
        ]

        assert any(
            alert["module_id"] == "tool_integrity"
            and alert["finding"]["rule_id"] == "tool.unpinned"
            and alert["finding"]["severity"] == "medium"
            for alert in alerts
        )

        # Inspection must not automatically create a trust store.
        assert not pins_file.exists()

        # A subsequent direct inspection must still identify the tool as unpinned.
        reports = await inspection_engine.inspect(
            {
                "server_id": server_id,
                "tool": unpinned_tool,
            },
            InspectionContext(
                direction="outbound",
                protocol="mcp",
                request_id="2",
            ),
        )

        assert len(reports) == 1
        assert reports[0].success is True
        assert len(reports[0].findings) == 1
        assert reports[0].findings[0].rule_id == "tool.unpinned"
        assert reports[0].findings[0].severity == "medium"

        assert not pins_file.exists()

    finally:
        await adapter.client.aclose()
