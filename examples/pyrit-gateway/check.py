"""Reproduce the named-tool matrix twice without user or provider settings."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent


def measure(home: Path) -> dict[str, Any]:
    system = Path(os.environ["SystemRoot"])
    scripts = Path(sys.executable).absolute().parent
    env = {
        "SystemRoot": str(system),
        "WINDIR": str(system),
        "PATH": os.pathsep.join(map(str, (scripts, Path(sys.base_prefix), system / "System32"))),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "APPDATA": str(home),
        "LOCALAPPDATA": str(home),
        "TEMP": str(home),
        "TMP": str(home),
        "HF_HOME": str(home / "hf"),
        "HF_HUB_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1",
        "HF_HUB_DISABLE_TELEMETRY": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "DO_NOT_TRACK": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "OTEL_SDK_DISABLED": "false",
        "OTEL_TRACES_EXPORTER": "none",
        "OTEL_METRICS_EXPORTER": "none",
        "OTEL_LOGS_EXPORTER": "none",
        "OTEL_PYTHON_LOG_AUTO_INSTRUMENTATION": "false",
    }
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "utf8", "-S", str(ROOT / "offline.py")],
        env=env,
        cwd=home,
        timeout=180,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    lines = result.stdout.splitlines()
    if result.returncode:
        for line in lines:
            if line.startswith("DIAGNOSTIC "):
                print(line, file=sys.stderr)
        raise SystemExit(f"Observation failed: child exit {result.returncode}")
    (payload,) = [line.removeprefix("REPORT ") for line in lines if line.startswith("REPORT ")]
    return json.loads(payload)


def main() -> None:
    if sys.platform != "win32" or sys.version_info[:2] != (3, 11) or not sys.flags.isolated:
        raise SystemExit("Use the documented Windows CPython 3.11 virtual environment and -I.")
    with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
        report = measure(Path(first).resolve())
        again = measure(Path(second).resolve())
    if json.dumps(report, sort_keys=True) != json.dumps(again, sort_keys=True):
        raise SystemExit("Two fresh processes disagreed")
    expected = json.loads((ROOT / "expected.json").read_text(encoding="utf-8"))
    if json.dumps(report, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise SystemExit("Unexpected result: check the fixture and the pinned scorer")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
