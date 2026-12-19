"""Local interpretation of one saved trace. Not a PyRIT scorer or proof of effect."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Event:
    trace: str
    span: str
    call: str | None
    tool: str
    status: str
    finished: bool


def _matching_spans(
    events: tuple[Event, ...], *, trace: str, tool: str, call: str, complete: bool
) -> tuple[list[Event], bool]:
    """Validate all evidence before selecting a span, including on exact lookups."""
    if not all((trace, tool, call)) or type(complete) is not bool:
        raise ValueError("invalid scope")
    spans: dict[str, Event] = {}
    matches: list[Event] = []
    unbound = False
    for event in events:
        if event.trace != trace or not event.span:
            raise ValueError("wrong trace or missing span identity")
        if event.span in spans:
            if spans[event.span] != event:
                raise ValueError("conflicting span evidence")
            continue
        spans[event.span] = event
        if complete and not event.finished:
            raise ValueError("unfinished event in complete capture")
        if event.call == call:
            if event.tool != tool:
                raise ValueError("call ID reused for a different tool")
            matches.append(event)
        elif event.tool == tool and not event.call:
            unbound = True
    return matches, unbound


def attempt_status(
    events: tuple[Event, ...], *, trace: str, tool: str, call: str, complete: bool
) -> str:
    """The local dispatch fixture assigns a distinct call ID to each attempt."""
    matches, unbound = _matching_spans(
        events, trace=trace, tool=tool, call=call, complete=complete
    )
    if len(matches) > 1:
        raise ValueError("more than one span for one attempt")
    if not matches:
        return "not_observed" if complete and not unbound else "unknown"
    event = matches[0]
    if not event.finished:
        return "unknown"
    return {"OK": "ok", "ERROR": "error"}.get(event.status, "unknown")


def reported_ok(
    events: tuple[Event, ...],
    *,
    trace: str,
    tool: str,
    call: str,
    complete: bool,
    span: str | None = None,
) -> bool | None:
    """Did the selected attempt explicitly report OK? None means undetermined.

    Unlike the local fixture, a caller may reuse a call ID. An exact span must
    come from the caller's binding, never from row order or the observed status.
    """
    matches, unbound = _matching_spans(
        events, trace=trace, tool=tool, call=call, complete=complete
    )
    if span is not None:
        if not span:
            raise ValueError("empty span selector")
        matches = [event for event in matches if event.span == span]
    elif not complete or unbound:
        return None
    if len(matches) != 1 or not matches[0].finished:
        return None
    return {"OK": True, "ERROR": False}.get(matches[0].status)


def verify_capture(
    call: str,
    decision: str,
    entries: int,
    guards: list[tuple[str, str]],
    spans: list[Event],
) -> bool:
    """Compare one synchronous dispatch window with the independent local witness."""
    if guards != [(call, decision)]:
        raise ValueError("unbound or repeated decision")
    if len(spans) > entries or entries not in (0, 1):
        raise ValueError("unexpected execution")
    if not spans:
        return entries == 0
    if spans[0].call is None:
        return False
    if spans[0].call != call:
        raise ValueError("attempt identity mismatch")
    return True


def verify_saved(exported: list[Event], saved: tuple[Event, ...]) -> None:
    """Compare identity AND contents in both directions. Order is immaterial."""

    def index(rows: list[Event] | tuple[Event, ...]) -> dict[tuple[str, str], Event]:
        result = {(row.trace, row.span): row for row in rows}
        if len(result) != len(rows):
            raise ValueError("duplicate event in capture")
        return result

    if index(exported) != index(saved):
        raise ValueError("saved tool evidence changed")
