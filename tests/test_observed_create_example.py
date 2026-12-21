"""Exercise the stand-alone observer without importing its modules into pytest."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_observed_create_example(tmp_path: Path) -> None:
    script = (
        Path(__file__).resolve().parents[1] / "examples" / "observed-create" / "test_observe.py"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "utf8", str(script)],
        cwd=tmp_path,
        capture_output=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "test_lost_return_does_not_assert_failed_call" in result.stderr
    assert "test_actual_versions_exercise_same_host" in result.stderr
    assert not list(tmp_path.iterdir())
