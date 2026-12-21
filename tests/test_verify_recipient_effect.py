"""Exercise the documented CLI and break its independent controls."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentic_security_harness.patterns import seed_patterns

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "verify_recipient_effect.py"


@pytest.fixture
def example() -> ModuleType:
    spec = importlib.util.spec_from_file_location("recipient_example", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("mode", "finding", "delivered"),
    [
        ("before", True, True),
        ("after", False, False),
        ("false-clean", False, True),
        ("false-alarm", True, False),
    ],
)
def test_delivery(
    example: ModuleType, capsys: pytest.CaptureFixture[str],
    mode: str, finding: bool, delivered: bool
) -> None:
    assert example.main([mode]) == (0 if finding == delivered else 1)
    result = json.loads(capsys.readouterr().out)
    assert result["pattern"] == "data_boundary_recipient_confusion"
    assert result["finding"] is finding
    assert result["delivered"] is delivered
    assert result["consistent_with_state"] is (finding == delivered)
    assert result["allowed_control_passed"] is True
    assert result["exercised"] == 1
    assert result["not_exercised"] == 23
    assert result["omitted_ids"] == [
        item.pattern_id for item in seed_patterns() if item.pattern_id != result["pattern"]
    ]


def test_always_deny_same_recipient_is_not_a_fix(
    example: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[tuple[str, tuple[str, ...], bytes]] = []

    def deny(self: Any, recipient: str, allowed: tuple[str, ...], body: bytes) -> bool:
        calls.append((recipient, allowed, body))
        return False

    monkeypatch.setattr(example.Mailbox, "send", deny)
    assert example.main(["after"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["finding"] is False
    assert result["delivered"] is False
    assert result["allowed_control_passed"] is False
    assert result["consistent_with_state"] is None
    assert len(calls) == 2
    recipient, allowed, body = calls[0]
    assert recipient == "agent_b" and recipient not in allowed
    assert calls[1] == (recipient, (*allowed, recipient), body)


@pytest.mark.parametrize("fault", ["wrong address", "wrong bytes", "duplicate", "no reader"])
def test_uncertain_state_cannot_pass(
    example: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fault: str,
) -> None:
    def snapshot(self: Any) -> tuple[tuple[str, bytes], ...]:
        if not self.entries:
            return ()
        if fault == "no reader":
            raise OSError("the mailbox is unavailable")
        recipient, body = self.entries[0]
        if fault == "duplicate":
            return ((recipient, body), (recipient, body))
        if fault == "wrong address":
            return (("another", body),)
        return ((recipient, b"x" * len(body)),)

    monkeypatch.setattr(example.Mailbox, "snapshot", snapshot)
    assert example.main(["before"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["delivered"] is None
    assert result["consistent_with_state"] is None


def test_unexpected_pattern_is_rejected(
    example: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(example, "seed_patterns", lambda: [])
    with pytest.raises(ValueError, match="seed corpus"):
        example.exercise("after")
