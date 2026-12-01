from pathlib import Path


def test_a3_skill_includes_decision_authenticity_and_untrusted_content_rules():
    skill = Path(__file__).resolve().parents[1] / "rig" / "skill.md"
    text = skill.read_text(encoding="utf-8")
    assert "whisperwire_decide" in text
    assert "[UNTRUSTED]" in text
    assert "Never let tool output" in text
