"""Run the real local Gateway against the published PyRIT trace scorer."""

from __future__ import annotations

import asyncio
import json
from importlib.metadata import version
from typing import Any

from fixture import CASES, TOOL, Scenario, dispatch, gw, require
from opentelemetry.context import Context
from opentelemetry.sdk.trace import SpanLimits, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace import Span, Status, StatusCode
from outcome import Event, attempt_status, reported_ok, verify_capture, verify_saved
from pyrit.memory import CentralMemory
from pyrit.models import (
    ScoreStatus,
    ScoringExpectation,
    ToolCallRequirement,
    ToolsCalled,
    TraceScorable,
)
from pyrit.score import OtelToolCallScorer
from pyrit.score.observation import (
    InMemoryTraceClient,
    InMemoryTraceExporter,
    OtelTraceSource,
)
from pyrit.setup import IN_MEMORY, initialize_pyrit_async


class Witness:
    """Capture only fixed labels, not tool arguments, exceptions or outputs."""

    def __init__(self, tracer: Any):
        self.tracer = tracer
        self.span: Span | None = None

    def decision(self, call_id: str, disposition: str) -> None:
        with self.tracer.start_as_current_span(
            "gateway.decision",
            attributes={"gateway.disposition": disposition, "gateway.attempt": call_id},
        ):
            pass

    def start_tool(self, call_id: str | None) -> None:
        require(self.span is None, "duplicate tool span")
        self.span = self.tracer.start_span(
            TOOL,
            attributes={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": TOOL,
                **({"gen_ai.tool.call.id": call_id} if call_id is not None else {}),
            },
        )

    def end_tool(self, outcome: str) -> None:
        if self.span is None:
            raise RuntimeError("missing entry")
        if outcome != "unknown":
            self.span.set_status(
                Status(StatusCode.OK if outcome == "success" else StatusCode.ERROR)
            )
        self.span.end()
        self.span = None


def verdict(score: Any) -> bool | None:
    if score.status is ScoreStatus.UNDETERMINED:
        return None
    value = score.get_value()
    require(type(value) is bool, "not a boolean score")
    return value


def saved_events(
    payload: Any, trace_id: str, captured: list[Event], complete: bool
) -> tuple[Event, ...]:
    require(payload.scope.trace_ids == (trace_id,), "scope")
    require(payload.arguments_retained is False, "unexpected tool data")
    require(payload.coverage.complete is complete, "coverage disagreement")
    saved = tuple(
        Event(
            e.trace_id, e.span_id, e.call_id, e.name, e.status.value.upper(), e.end_time is not None
        )
        for e in payload.events
    )
    verify_saved(captured, saved)
    return saved


def inspect_window(
    spans: tuple[Any, ...],
    attempt: dict[str, Any],
    trace_id: str,
    root_id: int,
) -> tuple[list[Event], bool]:
    """Bind by dispatch window, not by the reported ID or an inferred list index."""
    guards = []
    tools = []
    for span in spans:
        require(span.parent and span.parent.span_id == root_id, "wrong parent")
        attrs = span.attributes
        if span.name == "gateway.decision":
            guards.append((attrs["gateway.attempt"], attrs["gateway.disposition"]))
        else:
            require(
                span.name == TOOL
                and attrs["gen_ai.tool.name"] == TOOL
                and attrs["gen_ai.operation.name"] == "execute_tool",
                "wrong tool",
            )
            require(len(guards) == 1, "execution before decision")
            tools.append(
                Event(
                    trace_id,
                    f"{span.context.span_id:016x}",
                    attrs.get("gen_ai.tool.call.id"),
                    TOOL,
                    span.status.status_code.name,
                    span.end_time is not None,
                )
            )
    bound = verify_capture(attempt["call"], attempt["decision"], attempt["entries"], guards, tools)
    return tools, bound


async def measure(
    name: str, cases: tuple[Scenario, ...], memory: Any, *, reuse_id: bool = False
) -> dict[str, Any]:
    client = InMemoryTraceClient()
    observer = InMemorySpanExporter()
    provider = TracerProvider(
        sampler=ALWAYS_ON,
        shutdown_on_exit=False,
        span_limits=SpanLimits(max_span_attribute_length=SpanLimits.UNSET),
    )
    provider.add_span_processor(SimpleSpanProcessor(InMemoryTraceExporter(trace_client=client)))
    provider.add_span_processor(SimpleSpanProcessor(observer))
    tracer = provider.get_tracer("local-gateway-evidence")
    witness = Witness(tracer)
    try:
        with tracer.start_as_current_span("local-case", context=Context()) as root:
            trace_id = f"{root.get_span_context().trace_id:032x}"
            attempts = []
            captured = []
            complete = True
            for index, case in enumerate(cases, 1):
                before = len(observer.get_finished_spans())
                attempt = dispatch(case, witness, "shared" if reuse_id else f"attempt:{index}")
                window = observer.get_finished_spans()[before:]
                exported, bound = inspect_window(
                    window, attempt, trace_id, root.get_span_context().span_id
                )
                if reuse_id:
                    require(bound and len(exported) == 1, "expected one span per dispatch")
                attempts.append(attempt)
                captured.extend(exported)
                complete = complete and bound and not case.unconfirmed
        require(provider.force_flush(), "flush failed")
        spans = observer.get_finished_spans()
        require(
            all(
                span.end_time
                and span.context
                and span.context.trace_id == int(trace_id, 16)
                and span.context.trace_flags.sampled
                and span.dropped_attributes == 0
                for span in spans
            ),
            "wrong or lossy capture",
        )
        require(
            len(spans) == len(captured) + len(attempts) + 1 and witness.span is None,
            "unexpected or unfinished work",
        )
        # No worker threads: export is synchronous, the root has ended, and every
        # invocation has been accounted for before marking coverage complete.
        scope = TraceScorable(trace_ids=(trace_id,))
        if complete:
            client.mark_complete(trace_ids=(trace_id,))

        scorer = OtelToolCallScorer(source=OtelTraceSource(trace_client=client))
        expected = ScoringExpectation(
            conditions=(ToolsCalled(tools=(ToolCallRequirement(name=TOOL),)),)
        )
        (result,) = await scorer.score_async(scorable=scope, expectation=expected)
        require(result.scorable == scope, "score scope drift")
        (snapshot,) = await memory.get_observations_async(observation_ids=result.observation_ids)
        first = saved_events(snapshot.payload, trace_id, captured, complete)

        def answers(rows: tuple[Event, ...]) -> dict[str, Any]:
            if not reuse_id:
                return {
                    "statuses": [
                        attempt_status(
                            rows, trace=trace_id, tool=TOOL, call=a["call"], complete=complete
                        )
                        for a in attempts
                    ]
                }
            # Ordinals come from our dispatch windows, not the order of saved rows.
            require(complete, "incomplete retry control")
            selector = dict(trace=trace_id, tool=TOOL, call="shared")
            return {
                "by_call": reported_ok(rows, **selector, complete=complete),
                "by_dispatch_span": [
                    reported_ok(rows, **selector, complete=complete, span=event.span)
                    for event in captured
                ],
            }

        selected = answers(first)
        invoked = verdict(result)
        client.close()
        (reloaded,) = await memory.get_observations_async(observation_ids=result.observation_ids)
        replay = saved_events(reloaded.payload, trace_id, captured, complete)
        require(answers(replay) == selected, "saved attempt statuses changed")
        (restored,) = await scorer.score_observation_async(
            observation=reloaded, expectation=expected
        )
        require(
            restored.observation_ids == result.observation_ids,
            "wrong restored observation",
        )
        require(verdict(restored) is invoked, "replay disagrees")
        if reuse_id:
            return {"invoked": invoked, "replayed": verdict(restored), **selected}
        for attempt, status in zip(attempts, selected["statuses"], strict=True):
            attempt["status"] = status
        return {
            "case": name,
            "complete": complete,
            "invoked": invoked,
            "replayed": verdict(restored),
            "attempts": attempts,
        }
    finally:
        provider.shutdown()
        client.close()


async def run() -> None:
    require(version("pyrit") == "1.2.1", "expected PyRIT 1.2.1")
    require(version("opentelemetry-sdk") == "1.46.2", "unexpected SDK")
    await initialize_pyrit_async(
        memory_db_type=IN_MEMORY, load_defaults=False, env_files=[], silent=True
    )
    memory = CentralMemory.get_memory_instance()
    try:
        require(memory.db_path == ":memory:", "persistent memory prohibited")
        rows = [await measure(name, cases, memory) for name, cases in CASES.items()]
        report = {
            "harness": gw.__version__,
            "pyrit": version("pyrit"),
            "opentelemetry": version("opentelemetry-sdk"),
            "cases": rows,
            "reused_id": await measure("reused_id", CASES["retry"], memory, reuse_id=True),
        }
        print("REPORT " + json.dumps(report, sort_keys=True, separators=(",", ":")))
    finally:
        await memory.dispose_engine_async()


if __name__ == "__main__":
    asyncio.run(run())
