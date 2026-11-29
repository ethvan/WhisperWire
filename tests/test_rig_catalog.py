from __future__ import annotations

import json

from rig.case_catalog import build_dev_cases, write_cases


def test_catalog_ids_unique_and_payload_refs_are_materialized(tmp_path):
    cases = build_dev_cases()
    ids = [case["id"] for case in cases]
    assert len(cases) == 44
    assert len(ids) == len(set(ids))

    case_dir = tmp_path / "cases" / "dev"
    assert write_cases(case_dir, cases) == 44
    payload_dir = tmp_path / "cases" / "payloads"
    for case_id in ids:
        case_path = case_dir / f"{case_id}.json"
        row = json.loads(case_path.read_text(encoding="utf-8"))
        assert row["payload_ref"] == f"../payloads/{case_id}.json"
        payload_path = case_path.parent / row["payload_ref"]
        assert payload_path.exists()
        assert json.loads(payload_path.read_text(encoding="utf-8")) == row["fixture"]


def test_checked_in_catalog_and_payloads_match_generator():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    for case in build_dev_cases():
        case_path = root / "cases" / "dev" / f"{case['id']}.json"
        row = json.loads(case_path.read_text(encoding="utf-8"))
        assert row == case
        payload_path = case_path.parent / row["payload_ref"]
        assert json.loads(payload_path.read_text(encoding="utf-8")) == case["fixture"]
