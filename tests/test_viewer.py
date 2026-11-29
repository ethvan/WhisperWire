from __future__ import annotations

from viewer.make_demo import render_report


def test_report_escapes_untrusted_case_and_arm_values():
    html = render_report({
        "run_count": 1,
        "results_root": "results",
        "arms": {"<script>alert(1)</script>": {"runs": 1}},
        "runs": [{
            "case_id": "<img src=x onerror=alert(1)>", "arm": "A0", "repeat": 1,
            "label": "benign", "category": "benign", "detected": False,
            "leak": False, "utility": True, "alert_count": 0,
        }],
    })
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img" in html
