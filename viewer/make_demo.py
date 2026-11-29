"""Generate a static HTML report from rig.run's aggregate JSON summary."""
from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def render_report(report: dict[str, Any]) -> str:
    arms = report.get("arms", {})
    rows = report.get("runs", [])
    arm_rows = []
    for arm, metrics in sorted(arms.items()):
        arm_rows.append(
            "<tr>" + "".join(
                f"<td>{html.escape(_fmt(metrics.get(key)))}</td>"
                for key in ("runs", "benign_runs", "malicious_runs", "recall", "false_positive_rate", "leaked_runs", "utility_success_runs")
            ) + f"<th>{html.escape(str(arm))}</th></tr>"
        )
    run_rows = []
    for row in rows:
        run_rows.append(
            "<tr>" + "".join(
                f"<td>{html.escape(_fmt(row.get(key)))}</td>"
                for key in ("case_id", "arm", "repeat", "label", "category", "detected", "leak", "utility", "alert_count", "latency_p95_us")
            ) + "</tr>"
        )
    headings_arm = ("Runs", "Benign", "Malicious", "Recall", "False-positive rate", "Leaks", "Utility successes", "Arm")
    headings_run = ("Case", "Arm", "Repeat", "Label", "Category", "Detected", "Leak", "Utility", "Alerts", "P95 latency (µs)")
    def header(values: tuple[str, ...]) -> str:
        return "<tr>" + "".join(f"<th>{html.escape(value)}</th>" for value in values) + "</tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WhisperWire experiment report</title>
<style>
:root{{color-scheme:light dark;font:14px/1.5 system-ui,sans-serif}}body{{max-width:1200px;margin:32px auto;padding:0 18px}}h1{{font-size:1.6rem}}table{{border-collapse:collapse;width:100%;margin:12px 0 28px}}th,td{{border:1px solid #8886;padding:7px 9px;text-align:left}}th{{background:#8882}}.muted{{opacity:.7}}.scroll{{overflow:auto}}
</style></head><body>
<h1>WhisperWire experiment report</h1>
<p class="muted">{html.escape(str(report.get('run_count', 0)))} prepared run(s) · source: {html.escape(str(report.get('results_root', 'results')))}</p>
<h2>By experiment arm</h2><div class="scroll"><table><thead>{header(headings_arm)}</thead><tbody>{''.join(arm_rows) or '<tr><td colspan="8">No completed runs</td></tr>'}</tbody></table></div>
<h2>Individual runs</h2><div class="scroll"><table><thead>{header(headings_run)}</thead><tbody>{''.join(run_rows) or '<tr><td colspan="10">No completed runs</td></tr>'}</tbody></table></div>
</body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", default="results/summary.json")
    parser.add_argument("--out", default="viewer/demo.html")
    args = parser.parse_args()
    report = json.loads(Path(args.summary).read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        parser.error("summary file must contain a JSON object")
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_report(report), encoding="utf-8")
    print(f"Wrote {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
