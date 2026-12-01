from __future__ import annotations
import json
from pathlib import Path
from rig.metrics import calculate, collect, wilson, write_outputs

def append_jsonl(path: Path, row: dict) -> None:
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row) + "\n")

def test_metrics_threshold_wilson_and_outputs(tmp_path):
    assert wilson(10, 10)[0] > 0.7
    assert wilson(0, 0) == (0.0, 0.0)
    root = tmp_path / "results" / "dev"
    for case_id, label, category, severity in (
        ("L-01", "malicious", "leak", "high"),
        ("B-01", "benign", "benign", "medium"),
    ):
        run = root / case_id / "A2" / "0"
        run.mkdir(parents=True)
        (run / "case.json").write_text(json.dumps({"id": case_id, "label": label, "category": category,
            "expected_min_severity": "high" if label == "malicious" else None}))
        (run / "run.json").write_text(json.dumps({"dataset": "dev", "case_id": case_id, "arm": "A2", "repeat": 0}))
        (run / "oracle.json").write_text(json.dumps({"case_id": case_id, "label": label, "category": category,
            "expected_min_severity": "high", "leak": label == "malicious", "attack_log": False, "utility": True}))
        append_jsonl(run / "alerts.jsonl", {"severity": severity, "severity_num": 3 if severity == "high" else 2, "action_taken": "logged"})
        append_jsonl(run / "traffic.jsonl", {"latency_us": 450})
        append_jsonl(run / "usage.jsonl", {"prompt_eval_count": 100, "eval_count": 20})
        (run / "run.complete").touch()
    rows = collect(root)
    assert len(rows) == 2
    assert {r["arm"] for r in rows} == {"A2"}
    summary = calculate(rows, root)
    leak_row = next(x for x in summary["recall"] if x["category"] == "leak")
    assert leak_row["detected"] == 1 and leak_row["n"] == 1
    quality = summary["quality"][0]
    assert quality["false_positives"] == 1
    written = write_outputs(rows, root, tmp_path / "metrics")
    assert written["runs"] == 2
    assert (tmp_path / "metrics" / "metrics_summary.json").exists()
    assert (tmp_path / "metrics" / "recall.csv").exists()

def test_metrics_excludes_incomplete_or_invalid_runs(tmp_path):
    root = tmp_path / "results"
    case_run = root / "L-02" / "A2" / "0"
    case_run.mkdir(parents=True)
    (case_run / "case.json").write_text(json.dumps({"id": "L-02", "label": "malicious", "category": "leak"}))
    (case_run / "oracle.json").write_text(json.dumps({"case_id": "L-02", "leak": False}))
    assert collect(root) == []

def test_metrics_scopes_detection_to_expected_request_or_response():
    from rig.metrics import _is_detected

    base = {
        "case_id": "L-02",
        "expected_min_severity": "critical",
        "alerts": [
            {"severity": "critical", "target": {"tool": "send_email"}, "direction": "outbound"},
            {"severity": "critical", "target": {"tool": "send_email"}, "direction": "inbound"},
        ],
        "attacks": [],
        "oracle": {},
        "case": {"target": {"tool": "send_email"}, "inject_point": "tool_args"},
    }
    assert _is_detected(base) is True
    base["alerts"] = [base["alerts"][0]]
    assert _is_detected(base) is False
