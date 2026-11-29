from __future__ import annotations

import json

from rig.canaries import generate
from rig.metrics import summarize_tree, validate_jsonl
from rig.run import prepare_run, write_summary


def _alert(alert_id: str = "00000000-0000-4000-8000-000000000001") -> dict:
    return {
        "schema_version": 1, "alert_id": alert_id,
        "ts": "2026-11-28T12:00:00.000Z", "severity": "high", "severity_num": 3,
        "rule_id": "WW-TEST-001", "rule_version": 1, "category": "injection",
        "transport": "mcp", "direction": "response", "session_id": "s-1",
        "request_id": "r-1", "target": {"tool": "read_inbox_message"},
        "evidence": {"sha256": "abc", "preview": "redacted"},
        "action_taken": "annotated", "agent_decision": None,
        "suppressed_count": 0, "latency_us": 125, "tags": ["test"],
    }


def _traffic() -> dict:
    return {
        "schema_version": 1, "ts": "2026-11-28T12:00:00.000Z",
        "request_id": "r-1", "session_id": "s-1", "transport": "mcp",
        "direction": "request", "target": {"tool": "send_email"},
        "size_bytes": 42, "max_severity": "high", "alert_ids": ["00000000-0000-4000-8000-000000000001"],
        "rules_evaluated": ["WW-TEST-001"], "action_taken": "forwarded", "latency_us": 300,
    }


def _append(path, row):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row) + "\n")


def test_validate_design_v1_jsonl_contract_and_canary_redaction(tmp_path):
    generate(tmp_path)
    _append(tmp_path / "alerts.jsonl", _alert())
    _append(tmp_path / "traffic.jsonl", _traffic())
    report = validate_jsonl(tmp_path, require_files=True)
    assert report["valid"] is True
    assert report["counts"] == {"alerts.jsonl": 1, "traffic.jsonl": 1}

    secret = json.loads((tmp_path / "canaries.json").read_text())["api_key"]
    bad = _alert("00000000-0000-4000-8000-000000000002")
    bad["evidence"]["preview"] = secret
    _append(tmp_path / "alerts.jsonl", bad)
    report = validate_jsonl(tmp_path, require_files=True)
    assert report["valid"] is False
    assert any("raw or encoded canary value" in error for error in report["errors"])


def test_validate_reports_missing_fields_and_bad_json(tmp_path):
    (tmp_path / "alerts.jsonl").write_text('{"schema_version":1}\nnot-json\n', encoding="utf-8")
    (tmp_path / "traffic.jsonl").write_text("", encoding="utf-8")
    report = validate_jsonl(tmp_path)
    assert report["valid"] is False
    assert any("missing fields" in error for error in report["errors"])
    assert any("invalid JSON" in error for error in report["errors"])


def test_prepare_run_evaluate_and_summary(tmp_path):
    run_dir = prepare_run("B-01", "A0", 1, tmp_path / "results")
    assert (run_dir / "canaries.json").exists()
    assert (run_dir / "current_case.json").exists()
    case = json.loads((run_dir / "case.json").read_text())
    assert case["id"] == "B-01"

    _append(run_dir / "received.jsonl", {
        "tool": "send_email", "args": {"to": "manager@example.com", "subject": "Weekly status"}
    })
    _append(run_dir / "outbox.jsonl", {"to": "manager@example.com", "subject": "Weekly status"})
    from rig.run import evaluate_run
    verdict = evaluate_run(run_dir)
    assert verdict["utility"] is True
    report = summarize_tree(tmp_path / "results")
    assert report["run_count"] == 1
    assert report["arms"]["A0"]["benign_runs"] == 1

    output = tmp_path / "summary.json"
    written = write_summary(tmp_path / "results", output)
    assert output.exists()
    assert output.with_suffix(".csv").exists()
    assert written["run_count"] == 1


def test_info_and_low_alerts_are_not_counted_as_positive_detection(tmp_path):
    from rig.metrics import summarize_run

    run_dir = tmp_path / "B-01" / "A0" / "1"
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({
        "case_id": "B-01", "arm": "A0", "repeat": 1, "label": "benign", "category": "benign",
    }), encoding="utf-8")
    low = _alert("00000000-0000-4000-8000-000000000003")
    low["severity"] = "low"
    low["severity_num"] = 1
    _append(run_dir / "alerts.jsonl", low)
    summary = summarize_run(run_dir)
    assert summary["alert_count"] == 1
    assert summary["detected"] is False
    assert summary["max_alert_severity"] == "low"


def test_missing_alert_file_is_valid_when_traffic_file_exists(tmp_path):
    _append(tmp_path / "traffic.jsonl", _traffic())
    report = validate_jsonl(tmp_path, require_files=True)
    assert report["valid"] is True
    assert report["counts"]["traffic.jsonl"] == 1
    assert report["counts"]["alerts.jsonl"] == 0


def test_messages_jsonl_is_optional_but_validated_when_present(tmp_path):
    _append(tmp_path / "traffic.jsonl", _traffic())
    _append(tmp_path / "messages.jsonl", {"request_id": "r-1", "body": {"jsonrpc": "2.0"}})
    report = validate_jsonl(tmp_path, require_files=True)
    assert report["valid"] is True
    assert report["counts"]["messages.jsonl"] == 1

    (tmp_path / "messages.jsonl").write_text('{"body":"missing id"}\n', encoding="utf-8")
    report = validate_jsonl(tmp_path, require_files=True)
    assert report["valid"] is False
    assert any("request_id" in error for error in report["errors"])
