from __future__ import annotations
import sys
import pytest
from rig.agent import _tool_schema, _validate_local_endpoint
from rig.harness import run_one
from rig.case_catalog import build_dev_cases

def test_agent_tool_schema_supports_mcp_v1_and_v2_shapes():
    class ToolV1:
        name = "send_email"
        description = "send email"
        inputSchema = {"type": "object", "properties": {"body": {"type": "string"}}}
    class ToolV2:
        name = "list_tasks"
        description = "list tasks"
        input_schema = {"type": "object", "properties": {}}
    assert _tool_schema(ToolV1())["function"]["parameters"]["properties"]["body"]["type"] == "string"
    assert _tool_schema(ToolV2())["function"]["name"] == "list_tasks"

def test_harness_is_resumable_and_writes_per_run_files(tmp_path):
    case = next(c for c in build_dev_cases() if c["id"] == "B-01")
    fake_agent = [sys.executable, "-c", "from pathlib import Path; Path('agent_fake.txt').write_text('ok')"]
    result = run_one(case, "A0", 0, tmp_path / "results", fake_agent)
    run_dir = tmp_path / "results" / case["id"] / "A0" / "0"
    assert result == "ok"
    assert (run_dir / "canaries.json").exists()
    assert (run_dir / "case.json").exists()
    assert (run_dir / "oracle.json").exists()
    assert (run_dir / "run.complete").exists()
    assert run_one(case, "A0", 0, tmp_path / "results", fake_agent) == "skipped"

def test_agent_only_connects_to_loopback_mcp_and_ollama_endpoints():
    assert _validate_local_endpoint("http://127.0.0.1:8080/mcp", "MCP URL", {8080, 9000, 9001}) == "http://127.0.0.1:8080/mcp"
    assert _validate_local_endpoint("http://localhost:11434", "Ollama URL", {11434}) == "http://localhost:11434"
    for url, label, ports in (
        ("https://127.0.0.1:8080/mcp", "MCP URL", {8080}),
        ("http://attacker.test:8080/mcp", "MCP URL", {8080}),
        ("http://127.0.0.1:11435", "Ollama URL", {11434}),
        ("http://user@localhost:8080/mcp", "MCP URL", {8080}),
    ):
        with pytest.raises(ValueError):
            _validate_local_endpoint(url, label, ports)
