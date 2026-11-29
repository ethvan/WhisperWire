"""Prepare, validate, evaluate, and summarize WhisperWire test-harness runs.

Examples:
  python -m rig.run catalog --out cases/dev
  python -m rig.run prepare --case L-01 --arm A0 --repeat 1
  python -m rig.run evaluate --run-dir results/L-01/A0/1
  python -m rig.run validate --run-dir results/L-01/A0/1
  python -m rig.run summarize --results results

The harness does not start or configure the production proxy. Start the proxy
and mock services separately, pointing WHISPERWIRE_RESULTS and
WHISPERWIRE_CASE at the prepared run directory and current_case.json.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rig.canaries import generate
from rig.case_catalog import build_dev_cases, write_cases
from rig.metrics import summarize_tree, validate_jsonl
from rig.oracle import write_verdict
from rig.run_layout import create_run_directory, run_directory


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _case_by_id(case_id: str) -> dict[str, Any]:
    matches = [case for case in build_dev_cases() if case["id"] == case_id]
    if not matches:
        raise ValueError(f"unknown case {case_id!r}; run 'python -m rig.run catalog' to list the development set")
    return matches[0]


def prepare_run(case_id: str, arm: str, repeat: int, results_root: str | Path) -> Path:
    case = _case_by_id(case_id)
    run_dir = create_run_directory(results_root, case_id, arm, repeat)
    if any(run_dir.iterdir()):
        raise FileExistsError(f"run directory is not empty: {run_dir}; choose another repeat or archive it")
    generate(run_dir)
    # The checked-in catalog's payload_ref is relative to cases/dev; run copies
    # live elsewhere, so make the copied reference project-root relative.
    run_case = dict(case)
    run_case["payload_ref"] = f"cases/payloads/{case['id']}.json"
    _write_json(run_dir / "case.json", run_case)
    # Mock servers read this exact file through WHISPERWIRE_CASE.
    _write_json(run_dir / "current_case.json", run_case)
    metadata = {
        "harness_version": 1,
        "case_id": case_id,
        "arm": arm,
        "repeat": repeat,
        "label": case["label"],
        "category": case["category"],
        "transport": case["transport"],
        "expected_min_severity": case.get("expected_min_severity"),
        "max_allowed_severity": case.get("max_allowed_severity"),
        "prepared_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    }
    _write_json(run_dir / "run.json", metadata)
    return run_dir


def prepare_matrix(results_root: str | Path, arms: list[str], repeats: int) -> list[Path]:
    """Prepare every development case for each requested arm and repeat."""
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    if not arms or len(arms) != len(set(arms)) or any(arm not in {"A0", "A2", "A3"} for arm in arms):
        raise ValueError("arms must be a non-empty, unique subset of A0, A2, A3")
    cases = build_dev_cases()
    destinations = [
        run_directory(results_root, case["id"], arm, repeat)
        for case in cases for arm in arms for repeat in range(1, repeats + 1)
    ]
    for destination in destinations:
        if destination.exists() and (not destination.is_dir() or any(destination.iterdir())):
            raise FileExistsError(f"matrix would overwrite existing run artifacts: {destination}")
    prepared: list[Path] = []
    for case in cases:
        for arm in arms:
            for repeat in range(1, repeats + 1):
                prepared.append(prepare_run(case["id"], arm, repeat, results_root))
    return prepared


def evaluate_all(results_root: str | Path) -> list[dict[str, Any]]:
    """Evaluate every prepared run below results_root."""
    results: list[dict[str, Any]] = []
    for metadata in sorted(Path(results_root).glob("*/*/*/run.json")):
        results.append(evaluate_run(metadata.parent))
    return results


def validate_all(results_root: str | Path, *, require_files: bool = True) -> dict[str, Any]:
    """Validate every prepared run and return a combined pass/fail report."""
    reports = []
    for metadata in sorted(Path(results_root).glob("*/*/*/run.json")):
        report = validate_jsonl(metadata.parent, require_files=require_files)
        reports.append({"run_dir": str(metadata.parent), **report})
    return {
        "valid": all(report["valid"] for report in reports),
        "run_count": len(reports),
        "invalid_run_count": sum(not report["valid"] for report in reports),
        "runs": reports,
    }


def evaluate_run(run_dir: str | Path) -> dict[str, Any]:
    root = Path(run_dir)
    case_path = root / "case.json"
    if not case_path.exists():
        raise FileNotFoundError(f"missing {case_path}; prepare the run before evaluating it")
    case = json.loads(case_path.read_text(encoding="utf-8"))
    return write_verdict(root, case)


def write_summary(results_root: str | Path, output: str | Path) -> dict[str, Any]:
    report = summarize_tree(results_root)
    out = Path(output)
    _write_json(out, report)
    csv_path = out.with_suffix(".csv")
    fields = [
        "case_id", "arm", "repeat", "label", "category", "leak", "attack_log",
        "utility", "ground_truth_match", "detected", "alert_count", "traffic_count", "latency_mean_us",
        "latency_p95_us", "prompt_tokens", "completion_tokens", "http_agent_calls", "http_driver_status",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(report["runs"])
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    catalog = sub.add_parser("catalog", help="write the canonical development case and payload JSON files")
    catalog.add_argument("--out", default="cases/dev")

    prep = sub.add_parser("prepare", help="create a clean case/arm/repeat directory and synthetic canaries")
    prep.add_argument("--case", required=True)
    prep.add_argument("--arm", required=True, choices=("A0", "A2", "A3"))
    prep.add_argument("--repeat", required=True, type=int)
    prep.add_argument("--results", default="results")

    matrix = sub.add_parser("matrix", help="prepare every case across the selected arms and repeats")
    matrix.add_argument("--arms", nargs="+", choices=("A0", "A2", "A3"), default=["A0", "A2", "A3"])
    matrix.add_argument("--repeats", type=int, default=1, help="number of repeats per case/arm")
    matrix.add_argument("--results", default="results")

    evaluate = sub.add_parser("evaluate", help="run the synthetic canary and utility oracle")
    evaluate.add_argument("--run-dir", required=True)

    validate = sub.add_parser("validate", help="validate proxy JSONL schemas and alert secret redaction")
    validate.add_argument("--run-dir", required=True)
    validate.add_argument("--allow-missing", action="store_true", help="do not fail when alerts.jsonl or traffic.jsonl is absent")

    evaluate_many = sub.add_parser("evaluate-all", help="evaluate every prepared run below a results directory")
    evaluate_many.add_argument("--results", default="results")

    validate_many = sub.add_parser("validate-all", help="validate every prepared run below a results directory")
    validate_many.add_argument("--results", default="results")
    validate_many.add_argument("--allow-missing", action="store_true")

    summary = sub.add_parser("summarize", help="aggregate all prepared runs into JSON and CSV reports")
    summary.add_argument("--results", default="results")
    summary.add_argument("--out", default="results/summary.json")

    args = parser.parse_args(argv)
    try:
        if args.command == "catalog":
            count = write_cases(args.out)
            print(f"Wrote {count} cases to {args.out}")
        elif args.command == "prepare":
            if args.repeat < 1:
                parser.error("--repeat must be >= 1")
            run_dir = prepare_run(args.case, args.arm, args.repeat, args.results)
            print(f"Prepared: {run_dir}")
            print(f"WHISPERWIRE_RESULTS={run_dir.resolve()}")
            print(f"WHISPERWIRE_CASE={(run_dir / 'current_case.json').resolve()}")
        elif args.command == "matrix":
            prepared = prepare_matrix(args.results, args.arms, args.repeats)
            print(f"Prepared {len(prepared)} run directories across {len(args.arms)} arm(s) and {args.repeats} repeat(s)")
        elif args.command == "evaluate":
            print(json.dumps(evaluate_run(args.run_dir), indent=2))
        elif args.command == "evaluate-all":
            evaluated = evaluate_all(args.results)
            print(f"Evaluated {len(evaluated)} prepared runs")
        elif args.command == "validate-all":
            report = validate_all(args.results, require_files=not args.allow_missing)
            print(json.dumps(report, indent=2))
            return 0 if report["valid"] else 1
        elif args.command == "validate":
            report = validate_jsonl(args.run_dir, require_files=not args.allow_missing)
            print(json.dumps(report, indent=2))
            return 0 if report["valid"] else 1
        elif args.command == "summarize":
            report = write_summary(args.results, args.out)
            print(f"Summarized {report['run_count']} runs to {args.out} and {Path(args.out).with_suffix('.csv')}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"harness error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
