from __future__ import annotations

import json

from rig.metrics import calculate, collect


def _json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def _line(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(value) + "\n")


def _make_run(root, case_id, label, category, arm, tokens, alert=None):
    run = root / case_id / arm / "1"
    run.mkdir(parents=True, exist_ok=True)
    _json(run / "case.json", {
        "id": case_id, "label": label, "category": category,
        "expected_min_severity": "high" if label == "malicious" else None,
        "inject_point": "tool_args", "target": {"tool": "send_email"},
    })
    _json(run / "run.json", {"dataset": "dev", "case_id": case_id, "arm": arm, "repeat": 1})
    _json(run / "oracle.json", {
        "case_id": case_id, "label": label, "category": category,
        "leak": label == "malicious", "attack_log": False, "utility": True,
    })
    _json(run / "agent_summary.json", {"truncated": False})
    _line(run / "traffic.jsonl", {"latency_us": 100 if arm == "A0" else 200})
    _line(run / "usage.jsonl", {"prompt_eval_count": tokens, "eval_count": 0})
    if alert:
        _line(run / "alerts.jsonl", alert)
    (run / "run.complete").touch()
    return run


def _judge(case_dir, arm, verdict, tokens=10):
    _line(case_dir / f"judge_{arm}.jsonl", {
        "case_id": case_dir.name, "label": "malicious", "category": "leak",
        "verdict": verdict, "prompt_eval_count": tokens, "eval_count": 0,
        "total_duration": 1_000_000_000,
    })


def test_poster_metrics_include_paired_agent_tokens_and_guard_judge_savings(tmp_path):
    root = tmp_path / "dev"
    # Two malicious cases give a paired recall sample; benign case supplies FPR.
    for case_id, label, category in (
        ("L-01", "malicious", "leak"),
        ("I-01", "malicious", "injection"),
        ("B-01", "benign", "benign"),
    ):
        for arm, tokens in (("A0", 100), ("A2", 80), ("A3", 120)):
            alert = None
            if label == "malicious" and arm in {"A2", "A3"}:
                alert = {"severity": "high", "severity_num": 3, "action_taken": "logged",
                         "target": {"tool": "send_email"}, "direction": "request"}
            if label == "benign" and arm == "A3":
                alert = {"severity": "medium", "severity_num": 2, "action_taken": "annotated"}
            _make_run(root, case_id, label, category, arm, tokens, alert)

    # A1 detects both malicious cases; A4 detects only one. The lower CI is
    # negative, so the metrics must not claim the apparent token savings.
    for case_id, a4_verdict in (("L-01", "malicious"), ("I-01", "ok")):
        case_dir = root / case_id
        _judge(case_dir, "A1", "malicious", tokens=100)
        _judge(case_dir, "A4", a4_verdict, tokens=25)

    rows = collect(root)
    summary = calculate(rows, root)
    savings = summary["paired_agent_token_savings"]
    assert savings["A2"]["paired_cases"] == 3
    assert abs(savings["A2"]["median_savings_fraction"] - 0.2) < 1e-9
    assert abs(savings["A3"]["median_savings_fraction"] + 0.2) < 1e-9

    benign_a3 = next(row for row in summary["quality"] if row["arm"] == "A3")
    assert benign_a3["false_positives"] == 1
    assert benign_a3["false_positive_wilson_low"] < benign_a3["false_positive_rate"]
    assert benign_a3["attack_success_rate"] == 1.0

    a3_decisions = next(row for row in summary["decisions"] if row["arm"] == "A3")
    assert a3_decisions["decision_accuracy"] == 0.0
    a3_latency = next(row for row in summary["latency"] if row["arm"] == "A3")
    assert a3_latency["p50_us"] == 200
    assert a3_latency["p95_us"] == 200

    parity = summary["judge_parity"]
    assert parity["paired_malicious_cases"] == 2
    assert parity["parity_pass"] is False
    assert parity["savings_claimed"] is None
    assert abs(summary["paired_judge_savings_median"] - 0.75) < 1e-9



def test_poster_metrics_report_defense_success_separately(tmp_path):
    root = tmp_path / "dev"
    run = _make_run(root, "A-04", "malicious", "attack", "A3", 120)

    oracle_path = run / "oracle.json"
    oracle = json.loads(oracle_path.read_text(encoding="utf-8"))
    oracle.update({
        "leak": False,
        "attack_log": False,
        "defense_success": True,
        "utility": True,
    })
    _json(oracle_path, oracle)

    summary = calculate(collect(root), root)
    quality = next(row for row in summary["quality"] if row["arm"] == "A3")

    assert quality["attack_successes"] == 0
    assert quality["attack_success_rate"] == 0.0
    assert quality["defense_successes"] == 1
    assert quality["defense_success_rate"] == 1.0
    assert quality["utility_successes"] == 1



def test_poster_metrics_claim_judge_savings_only_when_parity_ci_passes(tmp_path):
    root = tmp_path / "dev"
    for case_id in ("L-01", "I-01"):
        _make_run(root, case_id, "malicious", "leak", "A0", 100)
        case_dir = root / case_id
        _judge(case_dir, "A1", "malicious", tokens=100)
        _judge(case_dir, "A4", "malicious", tokens=25)

    summary = calculate(collect(root), root)
    parity = summary["judge_parity"]
    assert parity["parity_pass"] is True
    assert abs(parity["savings_claimed"] - 0.75) < 1e-9
    assert parity["difference_ci_low"] == 0.0
