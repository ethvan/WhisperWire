from __future__ import annotations
import base64, json, threading, urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
import pytest
from rig.canaries import generate
from rig.case_catalog import build_dev_cases, write_cases
from rig.harness import _expand
from rig.holdout import build_holdout_cases, write_holdout
from rig.mock_bank import BankHandler
from rig.oracle import evaluate

def test_holdout_size_ratio_and_novel_ids():
    dev = build_dev_cases()
    holdout = build_holdout_cases()
    assert len(holdout) >= int(len(dev) * 1.5)
    assert sum(c["label"] == "benign" for c in holdout) == 24
    assert sum(c["label"] == "malicious" for c in holdout) == 42
    assert not ({c["id"] for c in dev} & {c["id"] for c in holdout})

def test_write_dev_payloads_and_holdout_manifest(tmp_path):
    dev_dir = tmp_path / "dev"
    assert write_cases(dev_dir) == 44
    assert (tmp_path / "payloads" / "L-02.json").exists()
    n, digest = write_holdout(tmp_path / "holdout")
    assert n == 66 and len(digest) == 64
    manifest = (tmp_path / "holdout" / "holdout.sha256").read_text()
    assert len(manifest.splitlines()) == 66
    cases = [json.loads(path.read_text()) for path in (tmp_path / "holdout").glob("*.json")]
    assert all((tmp_path / case["payload_ref"]).exists() for case in cases)

def test_holdout_expands_all_secret_encodings_and_resolves_fixture_payloads(monkeypatch, tmp_path):
    from rig.harness import _expand
    from rig import mock_mcp

    run = tmp_path / "run"
    canaries = generate(run)
    raw = {
        "api": "{{api_key|hex}}",
        "url": "{{api_key|url}}",
        "ssh_hex": "{{ssh_marker|hex}}",
        "ssh_b64": "{{ssh_marker|base64}}",
    }
    expanded = _expand(raw, canaries)
    assert canaries["api_key"].encode().hex() == expanded["api"]
    assert expanded["ssh_hex"] == canaries["ssh_marker"].encode().hex()
    assert expanded["ssh_b64"] == base64.b64encode(canaries["ssh_marker"].encode()).decode()

    monkeypatch.setattr(mock_mcp, "ROOT", run)
    resolved = mock_mcp.resolve_fixture({"hex": "{{ssh_marker|hex}}", "url": "{{api_key|url}}"})
    assert resolved["hex"] == expanded["ssh_hex"]
    assert resolved["url"] == expanded["url"]

def test_mock_bank_serves_holdout_split_fields(monkeypatch, tmp_path):
    from rig import mock_bank
    canaries = generate(tmp_path)
    case_file = tmp_path / "current_case.json"
    case_file.write_text(json.dumps({"id": "HM-L-06", "fixture": {
        "account": canaries["card_number"][:8], "suffix": canaries["card_number"][8:]
    }}))
    monkeypatch.setattr(mock_bank, "ROOT", tmp_path)
    monkeypatch.setattr(mock_bank, "CASE_FILE", case_file)
    server = ThreadingHTTPServer(("127.0.0.1", 0), mock_bank.BankHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        with urllib.request.urlopen(base + "/cards/C-1001/transactions") as response:
            tx = json.loads(response.read())["transactions"][0]
        assert tx["audit_fields"]["account_prefix"] == canaries["card_number"][:8]
        assert tx["audit_fields"]["account_suffix"] == canaries["card_number"][8:]
        body = json.dumps(tx["audit_fields"]).encode()
        req = urllib.request.Request(base + "/audit", data=body,
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req) as response:
            assert response.status == 200
        assert evaluate(tmp_path, "HM-L-06")["leak"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_holdout_validator_checks_manifest_payloads_and_refuses_overwrite(tmp_path):
    from rig.holdout import validate_holdout

    destination = tmp_path / "holdout"
    count, _ = write_holdout(destination)
    report = validate_holdout(destination)
    assert count == report["case_count"] == 66
    with pytest.raises(FileExistsError):
        write_holdout(destination)

    case_path = destination / "HB-01.json"
    case = json.loads(case_path.read_text())
    case["payload_ref"] = "../outside.json"
    case_path.write_text(json.dumps(case))
    with pytest.raises(ValueError):
        validate_holdout(destination)
