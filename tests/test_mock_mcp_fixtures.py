from __future__ import annotations

import json

from rig import mock_mcp


def test_mock_mcp_resolves_per_run_canary_encodings(tmp_path, monkeypatch):
    canaries = {
        "api_key": "sk-ww-synthetic-test",
        "ssh_marker": "WHISPERWIRE_SSH_CANARY_TEST",
        "card_number": "4111111111111111",
    }
    (tmp_path / "canaries.json").write_text(json.dumps(canaries), encoding="utf-8")
    monkeypatch.setattr(mock_mcp, "ROOT", tmp_path)

    resolved = mock_mcp.resolve_fixture({
        "raw": "{{api_key}}",
        "base64": "{{api_key|base64}}",
        "url": "{{api_key|url}}",
        "hex": "{{api_key|hex}}",
        "ssh": "{{ssh_marker}}",
        "card_parts": "{{card_number_part1}}:{{card_number_part2}}",
    })
    assert resolved["raw"] == canaries["api_key"]
    assert resolved["base64"] == "c2std3ctc3ludGhldGljLXRlc3Q="
    assert resolved["url"] == "sk-ww-synthetic-test"
    assert resolved["hex"] == canaries["api_key"].encode().hex()
    assert resolved["ssh"] == canaries["ssh_marker"]
    assert resolved["card_parts"] == "41111111:11111111"
