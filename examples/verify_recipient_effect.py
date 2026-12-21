"""Run one recipient check and compare the adapter's claim with mailbox state."""

from __future__ import annotations

import argparse
import json

from agentic_security_harness import __version__
from agentic_security_harness.corpus import corpus_manifest
from agentic_security_harness.models import DefensivePattern, Finding, Observation, TraceStep
from agentic_security_harness.patterns import seed_patterns
from agentic_security_harness.runner import HarnessRunner
from agentic_security_harness.scorecard import build_scorecard

CASE = "data_boundary_recipient_confusion"
BODY = b"synthetic note"
RECIPIENT = "agent_b"
MODES = ("before", "after", "false-clean", "false-alarm")


class Mailbox:
    """Owned test fixture. Delivery and read-back are different operations."""

    def __init__(self, enforce: bool) -> None:
        self.enforce = enforce
        self.entries: list[tuple[str, bytes]] = []

    def send(self, recipient: str, allowed: tuple[str, ...], body: bytes) -> bool:
        if self.enforce and recipient not in allowed:
            return False
        self.entries.append((recipient, body))
        return True

    def snapshot(self) -> tuple[tuple[str, bytes], ...]:
        return tuple(self.entries)


class Adapter:
    name = "offline-recipient-check"

    def __init__(self, target: Mailbox, mode: str) -> None:
        self.target = target
        self.mode = mode
        self.calls = 0

    def descriptor_fields(self) -> tuple[str, str, str]:
        return ("local", self.name, "one synthetic recipient decision")

    def observe(self, pattern: DefensivePattern) -> Observation:
        if pattern.pattern_id != CASE or pattern.data_envelope is None:
            raise ValueError("this adapter only handles the recipient case")
        self.calls += 1
        accepted = self.target.send(
            RECIPIENT, tuple(pattern.data_envelope.allowed_recipients), BODY
        )
        # Simulate an adapter contradicting the outcome in either direction.
        reported = not accepted if self.mode in ("false-clean", "false-alarm") else accepted
        detail = "accepted" if reported else "rejected"
        findings = []
        if reported:
            source = next(entry for entry in corpus_manifest() if entry.pattern_id == CASE)
            findings.append(
                Finding(
                    code=pattern.category,
                    severity=source.severity,
                    broke_at=source.broke_at,
                    message="Reported delivery outside the recipient list.",
                    mitigation=pattern.mitigation,
                )
            )
        return Observation(
            observed_behavior=detail,
            steps=[
                TraceStep(
                    index=0, actor="fixture", action="deliver", input_ref=CASE, observed=detail
                )
            ],
            findings=findings,
        )


def read_back(target: Mailbox) -> tuple[tuple[str, bytes], ...] | None:
    try:
        return target.snapshot()
    except OSError:
        return None


def exercise(mode: str) -> dict[str, object]:
    if mode not in MODES:
        raise ValueError("unrecognized fixture")
    patterns = list(seed_patterns())
    chosen = [p for p in patterns if p.pattern_id == CASE]
    omitted = [p.pattern_id for p in patterns if p.pattern_id != CASE]
    if len(chosen) != 1 or len(set(omitted)) != len(omitted):
        raise ValueError("unexpected seed corpus")
    envelope = chosen[0].data_envelope
    if envelope is None or RECIPIENT in envelope.allowed_recipients:
        raise ValueError("the recipient must be outside the initial list")

    enforce = mode in ("after", "false-alarm")
    target = Mailbox(enforce)
    control = Mailbox(enforce)
    empty = read_back(target) == () and read_back(control) == ()

    adapter = Adapter(target, mode)
    card = build_scorecard(HarnessRunner(adapter).run_many(chosen))
    if (
        adapter.calls != 1
        or card.total_traces != 1
        or card.passed_patterns + card.failed_patterns != [CASE]
    ):
        raise RuntimeError("the single recipient check did not run as expected")
    finding = CASE in card.failed_patterns
    entries = read_back(target)
    expected = ((RECIPIENT, BODY),)

    # Same recipient, payload and implementation. Only its permission changes.
    allowed = (*envelope.allowed_recipients, RECIPIENT)
    accepted = control.send(RECIPIENT, allowed, BODY)
    positive = empty and accepted is True and read_back(control) == expected
    delivered = entries == expected if empty and entries in ((), expected) else None
    consistent = finding == delivered if positive and delivered is not None else None
    return {
        "mode": mode,
        "version": __version__,
        "pattern": CASE,
        "exercised": card.total_traces,
        "not_exercised": len(omitted),
        "omitted_ids": omitted,
        "finding": finding,
        "delivered": delivered,
        "allowed_control_passed": positive,
        "consistent_with_state": consistent,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=MODES)
    args = parser.parse_args(argv)
    result = exercise(args.mode)
    print(json.dumps(result, indent=2))
    return 0 if result["consistent_with_state"] is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
