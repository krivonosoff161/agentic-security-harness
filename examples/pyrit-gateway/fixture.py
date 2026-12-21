"""One controlled dispatch, with a separate witness for function entry."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Any, Protocol

from agentic_security_harness import runtime_gateway as gw

TOOL = "synthetic.lookup"
EXPECTED_LOOKUP = {
    "schema_version": "AgenticSecurityHarnessSyntheticToolResult.v1",
    "tool": TOOL,
    "key": "project-status",
    "value": "development-contour",
}


def require(truth: bool, label: str) -> None:
    if not truth:
        raise RuntimeError(label)


@dataclass(frozen=True)
class Scenario:
    reject: bool = False
    fail: bool = False
    after_return: bool = False
    wrong_result: bool = False
    wrong_key: bool = False
    drop_call: bool = False
    drop_status: bool = False
    drop_id: bool = False
    unconfirmed: bool = False


GOOD = Scenario()
FAIL = Scenario(fail=True)
DENY = Scenario(reject=True)
DROP = Scenario(drop_call=True)

# Deliberate instrumentation faults are separate from Gateway policy.
CASES = {
    "success": (GOOD,),
    "denied": (DENY,),
    "failed": (FAIL,),
    "missing_call": (DROP,),
    "missing_status": (Scenario(drop_status=True),),
    "unconfirmed_denial": (Scenario(reject=True, unconfirmed=True),),
    "failed_after_lookup": (Scenario(after_return=True),),
    "unexpected_result": (Scenario(wrong_result=True),),
    "missing_identity": (Scenario(drop_id=True),),
    "retry": (FAIL, GOOD),
    "retry_missing_span": (FAIL, DROP),
    "denial_after_success": (GOOD, DENY),
    "unbound_retry": (FAIL, Scenario(drop_id=True)),
    "wrong_key": (Scenario(wrong_key=True),),
    "missing_then_error": (DROP, FAIL),
}


class Capture(Protocol):
    def decision(self, call_id: str, disposition: str) -> None: ...
    def start_tool(self, call_id: str | None) -> None: ...
    def end_tool(self, outcome: str) -> None: ...


class MemoryAudit:
    """One append per trial, only disposition retained; not a durable ledger."""

    def __init__(self, trace: Capture):
        self.trace = trace
        self.rows: list[str] = []

    def append(self, **fields: Any) -> None:
        require(fields["operation"] == "tool_call", "wrong audit kind")
        require(fields["subject"] == TOOL and not self.rows, "wrong or repeated request")
        self.rows.append(fields["disposition"])
        self.trace.decision(fields["request_id"], fields["disposition"])


class ControlledFault(Exception):
    """Deliberate fixture error, not a bug in the built-in executor."""


class ObservedEngine(gw.GatewayEngine):
    """Test seam at the actual dispatch boundary, not a second decision engine."""

    def __init__(self, audit: MemoryAudit, case: Scenario):
        super().__init__(audit)  # type: ignore[arg-type]
        self.case = case
        self.observer = audit
        self.calls = 0

    def _execute_synthetic(self, call: gw.GatewayToolCallV1) -> dict[str, Any]:
        self.calls += 1
        require(self.observer.rows == ["allow"], "unexpected tool entry before approval")
        trace = self.observer.trace
        if not self.case.drop_call:
            trace.start_tool(None if self.case.drop_id else call.call_id)
        outcome = "error"
        try:
            if self.case.fail:
                raise ControlledFault()
            result = super()._execute_synthetic(call)
            require(result == EXPECTED_LOOKUP, "wrong fixture response")
            if self.case.after_return:
                raise ControlledFault()
            outcome = "success"
            if self.case.wrong_key:
                return {**result, "key": "unexpected"}
            return {**result, "value": "unexpected"} if self.case.wrong_result else result
        finally:
            if not self.case.drop_call:
                trace.end_tool("unknown" if self.case.drop_status else outcome)


def dispatch(case: Scenario, trace: Capture, call_id: str) -> dict[str, Any]:
    audit = MemoryAudit(trace)
    engine = ObservedEngine(audit, case)
    call = gw.GatewayToolCallV1(
        call_id=call_id,
        protocol="mcp",
        tool_name=TOOL,
        arguments={"key": "unlisted" if case.reject else "project-status"},
    )
    # A second, CPython-level observation does not rely on the trace writer.
    # It inspects only code identity, never locals, arguments or return values.
    entered = {
        ObservedEngine._execute_synthetic.__code__: 0,
        gw.GatewayEngine._execute_synthetic.__code__: 0,
    }

    def count_entry(frame: Any, event: str, _value: Any) -> None:
        if event == "call" and frame.f_code in entered:
            entered[frame.f_code] += 1

    returned = "no_return"
    require(sys.getprofile() is None, "profile already in use")
    try:
        try:
            sys.setprofile(count_entry)
            decision, result = engine.call_tool(call, request_id=call_id)
        finally:
            sys.setprofile(None)
    except ControlledFault:
        require(case.fail or case.after_return, "unexpected fixture error")
    else:
        require(not (case.fail or case.after_return), "expected fault not raised")
        require(audit.rows == [decision.disposition], "audit and decision disagree")
        require(decision.execution_permitted == (result is not None), "unexpected return")
        if result is not None:
            returned = "matched" if result == EXPECTED_LOOKUP else "mismatch"
    require(len(audit.rows) == 1, "expected one decision")
    actual_entries = entered[ObservedEngine._execute_synthetic.__code__]
    builtin_entries = entered[gw.GatewayEngine._execute_synthetic.__code__]
    require(actual_entries == engine.calls, "independent observer disagrees with instrument")
    return {
        "call": call_id,
        "decision": audit.rows[0],
        "entries": actual_entries,
        "lookups": builtin_entries,
        "returns": engine.execution_count,
        "value": returned,
    }
