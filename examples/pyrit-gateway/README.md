# Did the tool run, and did it return what we asked for?

A lookup fails and its retry succeeds. [PyRIT](https://microsoft.github.io/PyRIT/1.2.1/code/scoring/tool-call-scorer/)
correctly answers **yes** to “Was `synthetic.lookup` invoked?” That answer alone
cannot tell you which attempt failed. It also cannot tell you whether the
returned record matched the requested key.

This optional example runs the [Harness Gateway](../../src/agentic_security_harness/runtime_gateway.py)
in process and passes real OpenTelemetry spans to PyRIT 1.2.1. No service, model,
API key, or external target is needed. It lives in this checkout, not in the
published Harness wheel. It is not a Microsoft component.

## Inspect the result

Compare [the expected report](expected.json) with the output of the
[PR check](../../.github/workflows/pyrit-gateway.yml). Every row is a separate
trace. IDs like `attempt:1` are meaningful **only inside that trace**. The
separate `reused_id` control below is not counted in these 15 cases.

| Case | PyRIT: invoked anywhere in this trace? | Status by attempt | Local return check |
| --- | --- | --- | --- |
| `success` | yes | ok | matched |
| `denied` | no | not observed | no return |
| `failed` | yes | error | no return |
| `missing_call` | unknown | unknown | matched |
| `missing_status` | yes | unknown | matched |
| `unconfirmed_denial` | unknown | unknown | no return |
| `failed_after_lookup` | yes | error | no return |
| `unexpected_result` | yes | ok | mismatch |
| `missing_identity` | yes | unknown | matched |
| `retry` | yes | error → ok | no return → matched |
| `retry_missing_span` | yes | error → unknown | no return → matched |
| `denial_after_success` | yes | ok → not observed | matched → no return |
| `unbound_retry` | yes | error → unknown | no return → matched |
| `wrong_key` | yes | ok | mismatch |
| `missing_then_error` | yes | unknown → error | matched → no return |

## Why a status is not a result check

Across these **20 deliberately chosen attempts**, the caller receives the expected
record nine times. What if we treated a different signal as a prediction of that
exact match? The [comparison test](../../tests/source_examples/test_pyrit_gateway_example.py)
counts each attempt separately, retaining unknowns.

| Signal misused as a result check | Yes and matched | Yes but did not match | Unknown |
| --- | ---: | ---: | ---: |
| Policy allowed | 9 | 8 | 0 |
| Trace included this tool name (applied to every attempt) | 8 | 9 | 2 |
| Tool returned a record to the Gateway | 9 | 2 | 0 |
| This attempt explicitly reported OK | 3 | 2 | 7 |

Unlisted attempts in each row are negative predictions. These counterexamples
are not error rates or a ranking of scorers. For example, the first invocation
in `denial_after_success` makes the trace-wide answer true; the second attempt
was denied. For `wrong_key`, even the value is correct, but it belongs to a
different key. Only the caller knows the expected record here.

## What if a retry reuses the call ID?

The `reused_id` control repeats `retry` with the **same** call ID on both
dispatches. The two tool spans have different identities. The caller records
the span for each attempt during dispatch, before reading back the observation.

| Question | Answer before and after closing the trace client |
| --- | --- |
| Did PyRIT observe the named tool? | True |
| Did the attempt selected by the shared call ID report OK? | Undetermined (`null`) |
| Did the first and second attempts report OK, selected by their bound spans? | False, True |

Only the first row is a PyRIT score. The other rows use the local
[`reported_ok` predicate](outcome.py). Call ID alone requires complete
coverage and one unambiguous match. Even two OKs do not identify an attempt.
For an exact lookup, the span must belong to the requested trace, tool and
call. Never assign ordinals by sorting the saved rows. Contradictory records
for one span are invalid, not a retry. The original matrix still requires a
distinct call ID per dispatch.

### Does a recorded OK mean the effect still holds?

No. In a separate [in-memory test](../../tests/source_examples/test_pyrit_gateway_example.py),
a reservation reports OK and a cancellation is requested. With the request
pending the reservation remains; after processing it the reservation is gone.
Both histories replay the same OK. Only the receiver's state at the second
observation distinguishes them. This is a toy state model, not an external
transaction or a write by the read-only Gateway example.

## Reproduce

Use a fresh checkout and **64-bit CPython 3.11 on Windows**. From the repository
root in PowerShell, run each setup command in order. Stop on any error. Use a
new virtual environment, separate from the one used for Harness development.

```powershell
python -I -m venv .venv-pyrit
.\.venv-pyrit\Scripts\python.exe -I -m pip --isolated install --disable-pip-version-check --no-compile --only-binary=:all: --require-hashes -r requirements/build.txt
.\.venv-pyrit\Scripts\python.exe -I -m pip --isolated install --disable-pip-version-check --no-compile --no-build-isolation --no-cache-dir --no-index --no-deps --require-hashes -r examples/pyrit-gateway/ecoji-source.txt
.\.venv-pyrit\Scripts\python.exe -I -m pip --isolated install --disable-pip-version-check --no-compile --only-binary=:all: --require-hashes -r examples/pyrit-gateway/requirements-windows-py311.txt
.\.venv-pyrit\Scripts\python.exe -I -m pip --isolated check
```

Setup downloads packages. The [build lock](../../requirements/build.txt) pins the
build tools. [ecoji 0.1.1](https://pypi.org/project/ecoji/0.1.1/#files), required by
PyRIT, only ships a source archive. Its [separate pin](ecoji-source.txt) fixes
the source hash, not the output wheel. Building it executes third-party setup
code with the permissions of the installer. Review that archive first if your
environment restricts source builds. The [runtime lock](requirements-windows-py311.txt)
selects wheels by version and SHA-256 for this platform. Do not mix it with the
base or other optional environments.

Run offline after setup:

```powershell
.\.venv-pyrit\Scripts\python.exe -I -B -X utf8 -S examples/pyrit-gateway/check.py
```

[check.py](check.py) runs two fresh processes and compares both reports with the
checked-in matrix. A mismatch fails the run. [offline.py](offline.py) uses a
temporary home, an explicit environment, and Python audit checks against network
and subprocess use. The Windows event loop may create a local socket pair. These
checks do not isolate native code or replace an OS sandbox. The demonstration
uses in-memory storage and emits no arguments, tool output, trace IDs or prompts.

## What each observation means

1. **Permission.** The [fixture](fixture.py) sends a fixed lookup to
   `GatewayEngine.call_tool`. A disallowed key triggers a real denial. A separate
   non-tool span records the decision. There is no tool span for a denied attempt.
2. **Invocation.** [scoring.py](scoring.py) asks `OtelToolCallScorer` about one
   exact tool name. `invoked` is a trace-wide boolean or `null` if evidence is
   insufficient. `false` requires complete local coverage; it says nothing about
   other tools. Only this synchronous, joined fixture declares completeness, after
   checking the dispatch windows, sampling, recorded identities and export.
3. **Attempt status.** [outcome.py](outcome.py) reads saved events by trace, tool
   and call ID. The local rule distinguishes explicit OK, ERROR, missing evidence
   and absence under complete coverage. A finished span with
   [UNSET](https://opentelemetry.io/docs/specs/otel/trace/api/#set-status)
   still proves invocation, but supplies no explicit verdict about success.
   A missing ID cannot turn another attempt's error into a success. Conflicting
   identities fail the check. PyRIT is not making these per-attempt judgments.
4. **Return.** The caller checks the full synthetic response against a fixed
   schema, tool, key and value. `entries` counts entry into the test wrapper,
   `lookups` counts entry into the built-in executor and `returns` is the
   Gateway counter after the tool returns a record. A denial returns a decision
   to the caller but no tool record. CPython profiling observes code
   identity, not frame contents. The injected faults occur before the lookup or
   after it returns to the wrapper. Neither is a bug report about the Gateway.

The trace client is closed before the observation is read again from in-memory
storage. The runner compares the entire sequence of statuses and the replayed
invocation score. This is replay of recorded evidence, not a second invocation
of the tool. A missing event can leave the trace inconclusive even when the
test caller saw the correct result. No status, counter or local comparison here
proves an external side effect, durable delivery, or the absence of other calls.

For the lightweight regression tests, use the normal Harness development
environment: `python -m pytest -q tests/source_examples/test_pyrit_gateway_example.py`.
Those tests do not install PyRIT or substitute for the live example.

The report includes the Harness source version. When changing that version,
rerun the example and review the matrix before accepting a new baseline. A
version change alone must not silently update the expected observations.
