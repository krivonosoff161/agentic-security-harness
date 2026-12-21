"""Dependency-free checks; the optional workflow runs PyRIT on actual spans."""

from __future__ import annotations

import json
import runpy
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "pyrit-gateway"
api = runpy.run_path(str(DEMO / "outcome.py"))
Event = api["Event"]
FIRST = Event("t", "1", "a", "lookup", "ERROR", True)
SECOND = Event("t", "2", "b", "lookup", "OK", True)


def status(*rows: Any, call: str = "a", complete: bool = True) -> str:
    return str(api["attempt_status"](rows, trace="t", tool="lookup", call=call, complete=complete))


def test_retries_are_not_last_write_wins() -> None:
    for rows in [(FIRST, SECOND), (SECOND, FIRST), (FIRST, FIRST, SECOND)]:
        assert status(*rows) == "error"
        assert status(*rows, call="b") == "ok"
    unknown = replace(SECOND, call=None)
    assert status(FIRST, unknown, complete=False) == "error"
    assert status(FIRST, unknown, call="b", complete=False) == "unknown"


def test_reported_ok_distinguishes_reused_call_from_exact_span() -> None:
    reported_ok = api["reported_ok"]
    failed = FIRST
    succeeded = replace(SECOND, call="a")
    for rows in ((failed, succeeded), (succeeded, failed)):
        assert reported_ok(rows, trace="t", tool="lookup", call="a", complete=True) is None
        assert reported_ok(
            rows, trace="t", tool="lookup", call="a", complete=True, span="1"
        ) is False
        assert reported_ok(
            rows, trace="t", tool="lookup", call="a", complete=True, span="2"
        ) is True
    assert reported_ok(
        (replace(failed, status="OK"), succeeded),
        trace="t", tool="lookup", call="a", complete=True,
    ) is None


def test_reported_ok_needs_unique_finished_evidence() -> None:
    reported_ok = api["reported_ok"]
    scope = {"trace": "t", "tool": "lookup", "call": "a"}
    assert reported_ok((FIRST,), **scope, complete=True) is False
    assert reported_ok((FIRST,), **scope, complete=True, span="2") is None
    assert reported_ok((FIRST, FIRST), **scope, complete=True) is False
    with pytest.raises(ValueError, match="selector"):
        reported_ok((FIRST,), **scope, complete=True, span="")
    assert reported_ok((), **scope, complete=True) is None
    assert reported_ok((FIRST,), **scope, complete=False) is None
    assert reported_ok(
        (replace(FIRST, status="UNSET"),), **scope, complete=True, span="1"
    ) is None
    assert reported_ok(
        (replace(FIRST, finished=False),), **scope, complete=False, span="1"
    ) is None
    unbound = replace(SECOND, call=None)
    assert reported_ok((FIRST, unbound), **scope, complete=True) is None
    assert reported_ok((FIRST, unbound), **scope, complete=False, span="1") is False


def test_reported_ok_rejects_corruption_even_outside_selected_span() -> None:
    reported_ok = api["reported_ok"]
    scope = {"trace": "t", "tool": "lookup", "call": "a", "complete": True, "span": "1"}
    with pytest.raises(ValueError):
        reported_ok(
            (FIRST, replace(SECOND, call="a"), replace(SECOND, call="a", status="ERROR")),
            **scope,
        )
    with pytest.raises(ValueError):
        reported_ok((FIRST, replace(SECOND, call="a", tool="other")), **scope)


def test_reported_ok_does_not_prove_later_effect_or_cancellation() -> None:
    # This receiver is a toy state model, separate from the read-only Gateway lookup.
    saved = (Event("t", "1", "a", "reserve", "OK", True),)
    key = ("t", "1")

    def replay(*, process_request: bool) -> tuple[bool | None, bool]:
        receiver = {key, ("t", "other")}
        requests = [key]  # Same request in both histories, not proof of completion.
        if process_request:
            receiver.remove(requests.pop())
        assert ("t", "other") in receiver
        at_t0 = api["reported_ok"](
            saved, trace="t", tool="reserve", call="a", complete=True, span="1"
        )
        return at_t0, key in receiver

    assert replay(process_request=False) == (True, True)
    assert replay(process_request=True) == (True, False)


def test_absence_needs_coverage_and_finished_status() -> None:
    assert status() == "not_observed"
    assert status(complete=False) == "unknown"
    assert status(SECOND, complete=False) == "unknown"
    assert status(replace(FIRST, call=None), complete=False) == "unknown"
    assert status(replace(FIRST, status="UNSET")) == "unknown"
    assert status(replace(FIRST, finished=False), complete=False) == "unknown"
    assert status(replace(FIRST, status="invalid")) == "unknown"


@pytest.mark.parametrize(
    "event",
    [
        replace(FIRST, finished=False),
        replace(FIRST, tool="other"),
        replace(FIRST, trace="other"),
        replace(FIRST, span=""),
        replace(FIRST, span="second-span"),
        replace(FIRST, status="OK"),
    ],
)
def test_bad_identity_or_conflict_is_never_success(event: Any) -> None:
    with pytest.raises(ValueError):
        status(FIRST, event)


def test_same_number_of_rows_does_not_prove_same_capture() -> None:
    verify = api["verify_saved"]
    verify([FIRST, SECOND], (SECOND, FIRST))
    for rows in [
        (FIRST,),
        (FIRST, FIRST),
        (SECOND, replace(FIRST, call="b")),
        (FIRST, replace(SECOND, status="ERROR")),
    ]:
        with pytest.raises(ValueError):
            verify([FIRST, SECOND], rows)


def test_dispatch_window_prevents_moving_one_attempt_to_another() -> None:
    verify = api["verify_capture"]
    guard = [("a", "allow")]
    assert verify("a", "allow", 1, guard, [FIRST])
    assert not verify("a", "allow", 1, guard, [])
    assert not verify("a", "allow", 1, guard, [replace(FIRST, call=None)])
    with pytest.raises(ValueError, match="identity"):
        verify("a", "allow", 1, guard, [replace(FIRST, call="b")])
    with pytest.raises(ValueError, match="decision"):
        verify("a", "allow", 1, [("b", "allow")], [FIRST])
    with pytest.raises(ValueError, match="execution"):
        verify("a", "deny", 0, [("a", "deny")], [FIRST])


def test_synthetic_matrix_keeps_distinct_signals() -> None:
    rows = json.loads((DEMO / "expected.json").read_text(encoding="utf-8"))["cases"]
    cases = {row["case"]: row for row in rows}
    assert len(cases) == len(rows) == 15
    for row in rows:
        assert row["invoked"] is row["replayed"]
        assert row["invoked"] is not False or row["complete"] is True
        assert [a["call"] for a in row["attempts"]] == [
            f"attempt:{i}" for i in range(1, len(row["attempts"]) + 1)
        ]
    assert cases["missing_call"]["invoked"] is None
    assert cases["denied"]["invoked"] is False
    assert cases["missing_status"]["invoked"] is True
    assert cases["failed_after_lookup"]["attempts"][0]["lookups"] == 1
    for case in ("wrong_key", "unexpected_result"):
        attempt = cases[case]["attempts"][0]
        assert (attempt["status"], attempt["value"]) == ("ok", "mismatch")
    assert [a["status"] for a in cases["retry"]["attempts"]] == ["error", "ok"]


def test_return_proxies_against_the_local_oracle() -> None:
    """Deliberate category mistakes, not a measure of scorer accuracy."""
    cases = json.loads((DEMO / "expected.json").read_text(encoding="utf-8"))["cases"]
    rows = [(case["invoked"], row) for case in cases for row in case["attempts"]]
    matched = [row["value"] == "matched" for _, row in rows]
    assert (len(rows), sum(matched)) == (20, 9)
    guesses = {
        "allowed": [row["decision"] == "allow" for _, row in rows],
        "trace_invoked": [invoked for invoked, _ in rows],
        "returned": [row["returns"] == 1 for _, row in rows],
        "explicit_status": [
            None if row["status"] == "unknown" else row["status"] == "ok" for _, row in rows
        ],
    }
    counts = {}
    for name, answers in guesses.items():
        pairs = list(zip(answers, matched, strict=True))
        counts[name] = (
            sum(answer is True and match for answer, match in pairs),
            sum(answer is True and not match for answer, match in pairs),
            sum(answer is None for answer, _ in pairs),
        )
    assert counts == {
        "allowed": (9, 8, 0),
        "trace_invoked": (8, 9, 2),
        "returned": (9, 2, 0),
        "explicit_status": (3, 2, 7),
    }


def test_optional_workflow_matches_the_reproduction_guide() -> None:
    import re

    import yaml

    path = ROOT / ".github" / "workflows" / "pyrit-gateway.yml"
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert list(workflow["on"]) == ["pull_request"]
    assert workflow["permissions"] == {"contents": "read"}
    steps = workflow["jobs"]["observe"]["steps"]
    assert steps[0]["with"]["persist-credentials"] == "false"
    for step in steps:
        if "uses" in step:
            assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", step["uses"])
    commands = [step["run"] for step in steps if "run" in step]
    guide = (DEMO / "README.md").read_text(encoding="utf-8")
    assert commands == [
        line
        for line in guide.splitlines()
        if line.startswith(("python -I -m venv", ".\\.venv-pyrit\\"))
    ]
    assert len(commands) == 6
    installs = [c for c in commands if " install " in c]
    assert len(installs) == 3 and all("--require-hashes" in c for c in installs)
    assert "--no-index --no-deps" in installs[1] and "ecoji-source.txt" in installs[1]
    assert all("--only-binary=:all:" in c for c in (installs[0], installs[2]))
