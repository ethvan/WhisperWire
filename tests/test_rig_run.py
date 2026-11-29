from __future__ import annotations

import pytest

from rig.run import prepare_run


def test_prepare_run_refuses_to_overwrite_existing_artifacts(tmp_path):
    run_dir = prepare_run("B-01", "A0", 1, tmp_path)
    (run_dir / "sentinel.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(FileExistsError):
        prepare_run("B-01", "A0", 1, tmp_path)
    assert (run_dir / "sentinel.txt").read_text(encoding="utf-8") == "keep"


def test_prepare_run_rejects_unknown_case_and_invalid_arm(tmp_path):
    with pytest.raises(ValueError):
        prepare_run("NOT-A-CASE", "A0", 1, tmp_path)
    with pytest.raises(ValueError):
        prepare_run("B-01", "A9", 1, tmp_path)


def test_prepare_matrix_preflights_and_creates_expected_number_of_runs(tmp_path):
    from rig.run import prepare_matrix

    prepared = prepare_matrix(tmp_path / "matrix", ["A0", "A2"], 2)
    assert len(prepared) == 44 * 2 * 2
    assert (tmp_path / "matrix" / "L-01" / "A0" / "1" / "run.json").exists()
    assert (tmp_path / "matrix" / "P-05" / "A2" / "2" / "canaries.json").exists()


def test_prepare_matrix_refuses_partial_overwrite(tmp_path):
    from rig.run import prepare_matrix

    existing = tmp_path / "matrix" / "B-01" / "A0" / "1"
    existing.mkdir(parents=True)
    (existing / "sentinel").write_text("keep", encoding="utf-8")
    with pytest.raises(FileExistsError):
        prepare_matrix(tmp_path / "matrix", ["A0"], 1)
    assert (existing / "sentinel").read_text(encoding="utf-8") == "keep"
