"""CLI cardinality is independent of the reports' integrity and meaning."""

import json
from pathlib import Path

import pytest

from agentic_security_harness import cli
from agentic_security_harness.validation import ValidationResult

FIELDS = (
    "report_dirs",
    "comparison_dirs",
    "external_dirs",
    "run_diff_dirs",
    "evidence_quality_dirs",
    "run_stats_dirs",
    "showcase_dirs",
    "local_swarm_dirs",
    "local_swarm_matrix_dirs",
    "evidence_campaign_dirs",
    "secret_leak_campaign_dirs",
    "secret_leak_variation_dirs",
    "semantic_drift_campaign_dirs",
    "semantic_propagation_campaign_dirs",
    "swarm_defense_contour_dirs",
    "swarm_defense_live_campaign_dirs",
    "marketing_web_injection_campaign_dirs",
    "marketing_web_live_campaign_dirs",
    "swarm_resilience_campaign_dirs",
    "context_consent_campaign_dirs",
    "tool_authority_campaign_dirs",
    "rag_context_campaign_dirs",
    "planner_task_campaign_dirs",
    "memory_rehydration_campaign_dirs",
    "agent_host_dirs",
    "r5_public_projection_dirs",
    "evidence_status_registry_files",
)


def test_unit_inventory() -> None:
    excluded = {
        "ok",
        "integrity_ok",
        "expectations_ok",
        "errors",
        "expectation_mismatches",
        "warnings",
        "evidence_statuses",
    }
    assert set(ValidationResult.model_fields) == set(FIELDS) | excluded
    result = ValidationResult(warnings=["no recognized objects"])
    assert result.recognized_count == 0
    assert "recognized_count" not in result.model_dump()


@pytest.mark.parametrize("name", FIELDS)
def test_unit_counts(
    name: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    result = ValidationResult.model_validate({name: ["one"]})
    assert result.recognized_count == 1
    monkeypatch.setattr(cli, "validate_path", lambda _: result)
    assert cli.main(["validate", "unused", "--require-artifacts"]) == 0
    assert "OK: artifacts" in capsys.readouterr().out
    assert cli.main(["validate", "unused", "--require-artifacts", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)[name] == ["one"]


@pytest.mark.parametrize("leaf", ["empty", "nested", "observation"])
def test_empty_tree_is_not_an_artifact(
    leaf: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    if leaf == "nested":
        (tmp_path / "empty").mkdir()
    if leaf == "observation":
        (tmp_path / "observation.json").write_text("{}", encoding="utf-8")
    for args, code in (([], 0), (["--require-artifacts"], 1)):
        base = ["validate", str(tmp_path), *args]
        assert cli.main(base) == code
        text = capsys.readouterr().out
        assert "NOT CHECKED: no recognized benchmark artifacts found" in text
        assert "OK: artifacts" not in text
        assert cli.main([*base, "--format", "json"]) == code
        out = ValidationResult.model_validate_json(capsys.readouterr().out)
        assert not out.recognized_count and out.warnings
        assert out.ok is (code == 0) and out.expectations_ok
        assert out.integrity_ok is out.ok
        assert out.errors == (["no recognized benchmark artifacts found"] if code else [])


@pytest.mark.parametrize(
    ("case", "count", "reason"),
    [
        ("missing", 0, "missing path"),
        ("file", 0, "not a directory"),
        ("broken", 1, "scorecard"),
        ("ambiguous", 0, "ambiguous artifact directory"),
    ],
)
def test_preserve_first_issue(
    case: str, count: int, reason: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "case"
    if case == "file":
        root.write_text("{}", encoding="utf-8")
    if case in {"broken", "ambiguous"}:
        root.mkdir()
        (root / "traces.json").write_text("[]", encoding="utf-8")
    if case == "ambiguous":
        (root / "showcase.json").write_text("{}", encoding="utf-8")
    for args in ([], ["--require-artifacts"]):
        base = ["validate", str(root), *args]
        assert cli.main(base) == 1
        assert "NOT CHECKED" not in capsys.readouterr().out
        assert cli.main([*base, "--format", "json"]) == 1
        out = ValidationResult.model_validate_json(capsys.readouterr().out)
        assert out.recognized_count == count
        assert any(reason in msg for msg in out.errors)
        assert "no recognized benchmark artifacts found" not in out.errors


def test_mixed_folder_and_registry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], pytestconfig: pytest.Config
) -> None:
    root = pytestconfig.rootpath
    registry = root / "docs" / "evidence-status-registry.json"
    assert cli.main(["validate", str(registry), "--require-artifacts"]) == 0
    assert "OK: artifacts" in capsys.readouterr().out
    (tmp_path / "empty").mkdir()
    for expected in (1, 2):
        out = tmp_path / f"demo-{expected}"
        assert cli.main(["run", "--target", "mock", "--out", str(out)]) == 0
        capsys.readouterr()
        base = ["validate", str(tmp_path), "--require-artifacts"]
        assert cli.main(base) == 0
        assert "OK: artifacts" in capsys.readouterr().out
        assert cli.main([*base, "--format", "json"]) == 0
        result = ValidationResult.model_validate_json(capsys.readouterr().out)
        assert result.recognized_count == expected and result.warnings and result.ok
