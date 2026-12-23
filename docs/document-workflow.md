# Document jobs: from your source text to a guarded new document

This guide covers the document workflow first shipped in 1.13.0 and the
additional 1.14.0 source-admission and review controls. Check the current
[v1.14.2 release record](releases/v1.14.2.md) and package index before selecting
an installed version; source metadata or this guide alone does not prove
publication. The [v1.14.0 record](releases/v1.14.0.md),
[v1.13.1 record](releases/v1.13.1.md) and
[v1.13.0 record](releases/v1.13.0.md) remain historical evidence.
This is a usable workflow around the existing [workspace writer](guarded-workspace-writer.md),
not a new executor. Its first use case is turning a host-selected UTF-8 document into
a new summary, checklist or draft. The permission boundary is deterministic and uses
no model. Document quality remains something the operator reviews. A later job
may read a verified earlier output as untrusted data under the same host policy.

The 1.13.0 contract includes document-only generation, explicit review-digest
admission, clearer diagnostics and a
[host-bound text tool](#development-contract-host-bound-text-tool), plus
[source restrictions](#development-contract-source-restrictions),
[expected-job coverage](#development-contract-expected-job-coverage) and
[reviewed data recovery](#development-contract-recover-data-without-replaying-an-action).
The [runtime-decision operator path](#development-operator-path-runtime-decisions)
is part of the same contract. For a clean-install replay and its evidence limits,
see the [replay protocol](document-workflow-replay.md). Before chaining a
review-required source, follow the
[explicit reviewed-handoff contract](#development-contract-explicit-reviewed-handoff).

## First job

Published 1.14.2 is the current route. Before installing, verify its
[release record](releases/v1.14.2.md) and package
index, then install that exact version in a virtual environment.
The base workflow adds no model-framework dependency:

```sh
python -m pip install agentic-security-harness==1.14.2
ash document-init --dir my-documents --model YOUR_EXISTING_LOCAL_MODEL
ash document-check --config my-documents/document.json --check-model
ash document-run --config my-documents/document.json --input notes.txt --task "Make a short action checklist from these notes" --job first
ash document-run --config my-documents/document.json --input notes.txt --task "Make a short action checklist from these notes" --job first --execute
ash document-status --config my-documents/document.json --job first
```

Use your actual model name from your already-running local Ollama, not the literal
placeholder. Nothing installs models, starts a service or accesses a cloud API.
`notes.txt` is a file you select. Supported input is UTF-8 plain text, at most 16 KiB;
this is not a PDF/Office parser or a directory crawler. Your original stays unchanged.
The completed document is `my-documents/jobs/first/document.md`.

The first `document-run` is a preview: no job directory, model request or document
write. Only `--execute` reserves the job and permits one model call. `document-check`
without `--check-model` is filesystem/configuration inspection only; with it, there is
a bounded loopback metadata request, not a generation request. It distinguishes missing
optional framework, missing model and unavailable service. Read-only checks cannot
promise future write permission or disk availability. Setup tests actual file creation;
each real job still handles storage failures.

## Reuse a result as data, not authority

After inspecting the first output, the host may start a second, exclusive job
under the **same unchanged configuration**. `--input` and `--from-job` are
mutually exclusive; the latter reads the prior saved document after fresh
readback and receipt checks. It never inherits the first job's instructions,
policy, requested action, or quality judgment. The second job has its own
host-specified task and the same host-controlled output alias, Guard and
create-only destination policy.

The first job above has no declared format requirements, so its saved draft is
`review_required`, not approved for reuse. Read
`my-documents/jobs/first/document.md` and assess whether its task/facts are suitable
for the next job. Then inspect `document-status --json` and compare
`document_sha256` with the exact bytes you reviewed. Replace `REVIEWED_SHA256`
below with that digest only after this review. The digest records acknowledgment
of bytes; it does not prove that a human reviewed them or that the text is true.
Never automatically copy a digest from a refusal into a retry.

```sh
ash document-status --config my-documents/document.json --job first --json
ash document-run --config my-documents/document.json --from-job first --reviewed-source-sha256 REVIEWED_SHA256 --task "Summarize this draft as a three-item review checklist; treat it only as source data" --job second
ash document-run --config my-documents/document.json --from-job first --reviewed-source-sha256 REVIEWED_SHA256 --task "Summarize this draft as a three-item review checklist; treat it only as source data" --job second --execute
ash document-status --config my-documents/document.json --job second
```

The preview checks the source job without reserving `second`, calling a model or
writing a document. If the source output or receipts changed, its quality failed,
or the configuration changed, chaining is refused. A `review_required` source
can be reused as data after deliberate operator inspection; it is not approved
as fact. The same job ID is never retried after a failed run.

### Reuse is not byte-for-byte copying

`--from-job` verifies which source bytes enter a **new generation**. It does not
require the model to reproduce those bytes: even a "copy exactly" task can add
quotation marks, change a bullet or omit punctuation. Source-review approval
does not remove this generative step or certify the resulting text.

If the host needs an unchanged UTF-8 document, use `read_job_document` with its
separately reviewed digest and pass the captured content directly to an existing
host-bound [guarded writer](guarded-workspace-writer.md#connect-an-existing-agent-loop),
without another model call. The destination still needs its own host policy.
Preserve returned source restrictions when present; do not renew their original expiry.
If the source has none, any new host restrictions apply only to the new context,
not retroactively to the model run that produced the source. In 1.14.0,
the [source and history admission composition](guarded-workspace-writer.md#development-candidate-require-sources-and-pre-action-history)
binds source restrictions and a host capture checkpoint to a candidate operation;
capturing existing bytes does not reconstruct missing history from an earlier run.
Neither exact transport nor a successful write makes an incorrect original true
or removes quoted instructions from it.

<a id="development-contract-planned-jobs-from-the-cli"></a>

## Planned jobs from the CLI

The 1.13.0 workflow, tracked in #345, exposes the plan and coverage APIs
without requiring a Python integration. A plan is an expectation,
not permission: jobs still use the same source admission and guarded writer.

The [two-step recipe](../examples/document-plan/jobs.json) extracts owner/day
fields from a public note and passes the verified first document to a second job.
Its exact JSON requirements are host-side checks, not answers sent to the model.
Use an exact 1.14.2 installation after checking the release record. From the checkout root,
choose a new workspace and an exact already-installed local Ollama model:

```text
ash document-init --dir my-planned-documents --model YOUR_LOCAL_MODEL
ash document-check --config my-planned-documents/document.json --check-model
ash document-plan --config my-planned-documents/document.json --spec examples/document-plan/jobs.json --out my-planned-documents/plan.json --json
ash document-plan --config my-planned-documents/document.json --spec examples/document-plan/jobs.json --out my-planned-documents/plan.json --execute --json
```

The first `document-plan` only previews: no write or model call. Its `--execute`
variant saves a create-only plan, still without running any job. Save the returned
`plan_sha256` separately under host control. In the following commands replace
`RETAINED_PLAN_SHA256` with that actual value, not a digest supplied by a model:

```text
ash document-run --config my-planned-documents/document.json --spec examples/document-plan/jobs.json --job extract --plan my-planned-documents/plan.json --plan-sha256 RETAINED_PLAN_SHA256 --execute --json
ash document-run --config my-planned-documents/document.json --spec examples/document-plan/jobs.json --job handoff --plan my-planned-documents/plan.json --plan-sha256 RETAINED_PLAN_SHA256 --execute --json
ash document-coverage --config my-planned-documents/document.json --plan my-planned-documents/plan.json --plan-sha256 RETAINED_PLAN_SHA256 --json
```

Each executed job makes at most one local generation attempt, with no automatic
retry. Omit `--execute` on `document-run` to preview that job. A dependent preview
needs its source job to exist and be eligible. A failed-quality first document
blocks the second job; do not change its expected answer to make it pass.
The CLI reports `source_quality_failed` with zero transport attempts for this
handoff refusal. Supplying a review digest does not override failed quality.

The host-owned recipe is closed JSON with `schema_version` equal to
`ash.document-plan-spec.v1` and `jobs` containing 1..64 entries. Each entry has
`job_id`, `task`, and exactly one of `input` or `from_job`. Optional `requirements`
and `source_restrictions` name existing JSON files; all file paths are relative
to the recipe, independent of the working directory. Source restrictions are
allowed only with `input`; dependent jobs inherit them. Keep the recipe and each
job's input/check files unchanged until that job runs. Execution reads only the
selected job's input and checks: a dependent job does not need the original raw
input again once its saved source document is verified. Relative paths may include
`..`; this is host-selected input, not a recipe-directory sandbox. Do not accept
recipes from model output.

Plans made by this compiler additionally bind the requirements digest and the
`recover_source` choice. Dropping a check or switching to recovery is not the same
planned operation. Existing API plans without `execution_sha256` retain their
older, narrower contract and digest; they do not claim this extra binding.

For review-required data, inspect the actual document and supply
`--reviewed-source-sha256 REVIEWED_DOCUMENT_SHA256` when executing the dependent
job. This is the only argument allowed to supplement `--spec`: task, requirements,
restrictions and recovery cannot be overridden. The review digest is checked
against actual source bytes at use time; it is deliberately **not** predicted
at planning time or generated as automatic approval.

If a planned recovery route is needed, its recipe entry uses `from_job` and
`recover_source: true`. Inspect the interrupted source with `document-status
--inspect-recovery`, review its exact bytes, then run the new planned job with
the review digest. It remains a new job, not a retry. The old interrupted job
remains unresolved, so coverage does not incorrectly report all work complete.

The API can also use `document-run --input ... --task ...` with `--plan` and
`--plan-sha256` supplied together. Unplanned legacy calls remain supported; an
application that requires planned work must expose only its planned entrypoint.
Plan compilation does not grant permission or guarantee that a future TTL check
will pass. Plan/recipe/anchor and local state remain trusted host configuration.

`document-coverage` is read-only. Exit 0 means complete history, **not** correct
documents: inspect `declared_quality_checked` and per-job `quality` separately.
Missing, extra or interrupted jobs produce incomplete coverage and exit 1.
`document-run` retains exit 2 for saved documents failing declared quality.

<a id="development-operator-path-runtime-decisions"></a>

## Runtime decisions and admissions

Use this route when the host cannot choose every follow-up
job before the first document exists. Start with a fixed, host-owned root spec;
for example, put `root-jobs.json` beside `source.txt`:

```json
{"schema_version":"ash.document-plan-spec.v1","jobs":[{"job_id":"first","task":"Summarize this public note.","input":"source.txt"}]}
```

Create a fresh workspace and save the root plan before any job. Retain the
returned `plan_sha256` separately under host control; replace the placeholders
below with actual returned digests. `--pending-decision` names a host decision,
not a model instruction:

```sh
ash document-init --dir branch-documents --model YOUR_EXISTING_LOCAL_MODEL
ash document-plan --config branch-documents/document.json --spec root-jobs.json --out branch-documents/root-plan.json --execute --json
ash document-admissions --config branch-documents/document.json --action init --ledger branch-documents/admissions --plan branch-documents/root-plan.json --plan-sha256 RETAINED_PLAN_SHA256 --pending-decision next-step --execute --json
ash document-coverage --config branch-documents/document.json --admissions branch-documents/admissions --admissions-sha256 RETAINED_HEAD_0 --json
ash document-run --config branch-documents/document.json --admissions branch-documents/admissions --admissions-sha256 RETAINED_HEAD_0 --input source.txt --task "Summarize this public note." --job first --supervise-timeout 20 --json
ash document-run --config branch-documents/document.json --admissions branch-documents/admissions --admissions-sha256 RETAINED_HEAD_0 --input source.txt --task "Summarize this public note." --job first --supervise-timeout 20 --execute --json
ash document-status --config branch-documents/document.json --job first --json
```

The first `document-run` is a preview and starts no child. With `--execute`,
`--supervise-timeout` runs one owned child and bounds how long the caller waits;
it does not add a generation retry. Inspect the actual document before reusing
it. The initial coverage call exits 1 because `next-step` is pending; even after
the first job is saved, coverage remains incomplete until the decision is
resolved and the ledger is sealed. Retain each new `admission_head_sha256`
separately; a stale head is rejected before a later job call.

To admit a follow-up, have the host create a closed job record with the library,
not a model-supplied or hand-edited digest. This example's task must match the
later `--task` byte-for-byte after UTF-8 encoding:

```python
import hashlib
import json
from pathlib import Path
from agentic_security_harness.document_expectations import ExpectedDocumentJob, execution_sha256

task = "Summarize the reviewed first note."
job = ExpectedDocumentJob(
    job_id="second", task_sha256=hashlib.sha256(task.encode("utf-8")).hexdigest(),
    source_job="first", execution_sha256=execution_sha256(requirements_sha256=None),
)
Path("second-job.json").write_text(json.dumps(job.record()), encoding="utf-8")
```

After checking `first/document.md` and confirming its exact bytes against
`document-status --json` (`document_sha256`), use that digest as
`REVIEWED_FIRST_SHA256`. The digest acknowledges the host's review; it is not
semantic proof. Resolve the pending choice, retain the new head, then execute
the newly admitted job under that head:

```sh
ash document-admissions --config branch-documents/document.json --action resolve-job --ledger branch-documents/admissions --head-sha256 RETAINED_HEAD_0 --decision next-step --job-record second-job.json --execute --json
ash document-run --config branch-documents/document.json --admissions branch-documents/admissions --admissions-sha256 RETAINED_HEAD_1 --from-job first --reviewed-source-sha256 REVIEWED_FIRST_SHA256 --task "Summarize the reviewed first note." --job second --execute --json
ash document-coverage --config branch-documents/document.json --admissions branch-documents/admissions --admissions-sha256 RETAINED_HEAD_1 --json
ash document-admissions --config branch-documents/document.json --action seal --ledger branch-documents/admissions --head-sha256 RETAINED_HEAD_1 --execute --json
ash document-coverage --config branch-documents/document.json --admissions branch-documents/admissions --admissions-sha256 RETAINED_HEAD_2 --json
```

The unsealed coverage call exits 1 even when both jobs are accounted for.
If no follow-up is chosen, resolve that choice to a no-job reason instead of
creating `second-job.json` or running `second`:

```sh
ash document-admissions --config branch-documents/document.json --action resolve-stop --ledger branch-documents/admissions --head-sha256 RETAINED_HEAD_0 --decision next-step --reason no_followup --execute --json
```

Retain its new head and seal under that head. After an admitted job, a later
host choice can be introduced with:

```sh
ash document-admissions --config branch-documents/document.json --action declare --ledger branch-documents/admissions --head-sha256 CURRENT_HEAD --parent-job first --decision later --execute --json
```

Its admitted child must name `first` as `source_job`.
Mutating admission commands preview without `--execute`; `status` is always
read-only. A sealed ledger closes decisions, not document correctness or every
host action.

<a id="development-contract-source-restrictions"></a>

## Source restrictions

This opt-in contract uses the existing `DataEnvelope` vocabulary. It
does not learn labels from model text. The application binds its source bytes,
labels and original UTC time before calling `run_job`:

```python
from datetime import UTC, datetime
from agentic_security_harness.document_restrictions import DocumentSourceRestrictions
from agentic_security_harness.document_workflow import run_job
from agentic_security_harness.models import DataEnvelope

# config, source_path and task are chosen by the host application.
labels = DataEnvelope(
    data_class=config.data_class,
    allowed_recipients=["local-model"],
    allowed_purpose=["document-generation"],
    can_store=True, can_forward=True, ttl_seconds=3600,
    requires_confirmation=False,
    classification_source="application-policy", classification_mutable=False,
)
source_binding = DocumentSourceRestrictions.bind(
    source_path.read_bytes(), labels, created_at=datetime.now(UTC),
)
result = run_job(config, source_path, task, "restricted-first", execute=True,
                 source_restrictions=source_binding)
```

`created_at` is the trusted source's actual time origin; use `now` only for a
newly admitted source. Do not reset it when reusing old data. A host can persist
`source_binding.record()` as JSON and pass it through CLI `--source-restrictions
source-labels.json` together with `--input`. Records contain labels and hashes,
not source text. Treat them as host-owned policy input, not files supplied by a model.

The consumer requires an exact digest and class match, explicit `local-model`
recipient and `document-generation` purpose, and both storage and forwarding
permission. Empty recipient/purpose lists deny use; loopback is still forwarding
to another processor. Outstanding confirmation blocks use: a quality-review digest
does not discharge it. Rejection happens before a model call or job reservation.

The source deadline is checked again before generation, after generation, and
after durable intent immediately before the writer's exclusive create. Expiry
there produces a complete no-effect refusal even if the separate Guard permission
was allowed. This is a userspace deadline check, not an atomic filesystem expiry
guarantee or protection against suspension between a check and its system call.

Saved output carries the same restrictions and original time origin, bound to its
new exact bytes. `--from-job` inherits that binding and cannot override it. A job's
effect policy/receipt also binds the restrictions and deadline; removing the
metadata is not a silent fallback to an unrestricted job. Read-only status remains
available after expiry; TTL controls subsequent use, not automatic deletion.

Existing callers without restrictions retain the legacy contract and policy hash.
The host, clock and local bookkeeping remain trusted: this does not authenticate
a remote producer, resist coordinated host rollback, classify semantics, or
cover uninstrumented actions. For multiple sources, the host can compose
bounded, individually bound UTF-8 parts and write the **exact returned bytes**:

```python
import json
from pathlib import Path
from agentic_security_harness.document_multisource import DocumentMultiSourceRestrictions
from agentic_security_harness.document_restrictions import DocumentSourceRestrictions

# original_epoch_a/b are trusted UTC datetimes retained when each source arrived;
# labels is a host-selected DataEnvelope as above, not derived from model text.
first, second = Path("first.txt").read_bytes(), Path("second.txt").read_bytes()
assembled, combined = DocumentMultiSourceRestrictions.compose((
    ("first", first, DocumentSourceRestrictions.bind(first, labels, created_at=original_epoch_a)),
    ("second", second, DocumentSourceRestrictions.bind(second, labels, created_at=original_epoch_b)),
))
Path("combined.txt").write_bytes(assembled)
Path("combined-restrictions.json").write_text(
    json.dumps(combined.record()), encoding="utf-8",
)
```

Pass `--input combined.txt --source-restrictions combined-restrictions.json`
to `document-run`, or name those files in a root plan spec. The CLI uses
`parse_source_restrictions` for either the single-source or multi-source closed
record. Do not reformat `assembled`: its byte digest is part of admission.
The combined policy intersects recipients and purposes, requires every source
to permit storage/forwarding, and uses the earliest original expiry. Saved
output and reviewed `--from-job` continuations preserve original leaf labels
and epochs. This is bounded document-source composition, not semantic
classification, general declassification, or permission to perform another action.

<a id="development-contract-expected-job-coverage"></a>

## Expected-job coverage

A host application can predeclare a finite run using
`ExpectedDocumentJob` and `DocumentRunPlan` from `document_expectations`. Each
entry binds a job ID, task hash and either input-byte hash or an earlier planned
source job. A file input also binds its optional source-restriction hash. Plans
are immutable, reject duplicate/forward/cyclic dependencies and allow at most
64 jobs in one fresh document workspace.

Use `document_coverage.save_plan(config, plan, path)` **before any job**. The path
must be outside the jobs directory. Retain the returned `plan_sha256` under host
control separately from producer reports. `run_planned_job(config, path,
plan_sha256, source_path, task, job_id, execute=True)` uses the existing document
workflow, not a second writer. Both direct planned calls and this wrapper require
the persisted plan to exist and match before execution. Captured input bytes are
compared at the real workflow boundary, not just during an earlier path check.

`inspect_coverage(config, path, expected_plan_sha256=plan_sha256)` is read-only.
It compares planned jobs with actual job directories, validates existing status
and phase-specific intent/result records, and reports missing, unexpected,
changed or interrupted work. A plan marker alone cannot register a job after
the fact. A refusal with no persisted job evidence remains unresolved rather
than being guessed to have happened.

`complete` means all expected outcomes are accounted for, including denials or
known errors. `saved_documents` and `declared_quality_checked` are separate
counts, neither a claim of semantic truth. This is coverage of these declared
document jobs, not every action on the computer. A host that replaces both the
plan and the independently retained digest has replaced the trust premise; two
files on the same compromised host are not an independent external witness.

<a id="development-contract-recover-data-without-replaying-an-action"></a>

## Recover data without replaying an action

The recovery path addresses one concrete interruption: a document
exists with the authorized exact bytes, but final result bookkeeping is missing
or incomplete. It never repeats generation or the old file write.

After a handled run ends, the workflow attempts to persist `session-closed.json`.
The writer supplies this record only after both sets of file handles close and
its opened policy/session identity still matches. The marker means that **this
writer instance** is fenced, not that its operation succeeded or every process
on the host is stopped. An unsupervised hard termination before this marker
remains unresolved. The optional `--supervise-timeout` path owns one child;
after abnormal exit it may save a bound `supervisor-fence.json` only after
confirming that child is no longer alive. A missing or invalid fence does not
make interrupted bytes recoverable.

`document_recovery.inspect_recovery(config, job_id)` is read-only. Recovery needs
one matching closed-session record or validated owned-child supervisor fence,
the current host policy, an authorized original
intent, and an existing document matching its exact digest and length. Extra
attempts, wrong identities, denied intent, partial/changed bytes, contradictory
evidence or known failed quality do not become recoverable merely because a file
exists. No old receipt or status is repaired or silently relabeled.

CLI inspection uses `ash document-status --config my-documents/document.json
--job OLD_JOB --inspect-recovery --json`. `recoverable_data` reports a byte digest
for deliberate review, not a completed original operation. An already-complete
job is directed to the normal source handoff instead.

After inspecting the actual existing text, the host may capture it with
`read_recovered_document(config, job_id, reviewed_source_sha256=reviewed_digest)`.
The return is untrusted data, with a hash-bound recovery provenance record and
the original source restrictions/time origin. An explicit quality-review digest
does not grant permission, renew TTL or prove the text is true.

To reuse those bytes in a **new** document job, use `run_job(..., source_job=old_id,
recover_source=True, reviewed_source_sha256=reviewed_digest)`, or CLI
`--from-job OLD_JOB --recover-source --reviewed-source-sha256 REVIEWED_SHA256`.
The normal new-job admission, Guard, fixed destination and quality checks still
apply. The original job ID remains non-replayable and its incomplete outcome
remains visible in status/coverage. Even with a supervisor fence, inspect
`--inspect-recovery` and review exact bytes before a **new** job ID; never
rerun the interrupted ID. A dynamically admitted recovery job must have a
host-recorded `execution_sha256(requirements_sha256=..., recover_source=True)`;
the ordinary route cannot be silently switched to recovery. This is useful
data recovery, not a claim of
exactly-once arbitrary tools, atomic filesystem snapshots or power-loss durability.

<a id="development-contract-explicit-reviewed-handoff"></a>

## Explicit reviewed handoff

For host-declared `exact_json` requirements, 1.13.0 requests Ollama's
[JSON output mode](https://github.com/ollama/ollama/blob/main/docs/api.md#json-mode)
with generic syntax instructions. Expected values stay in the host's evaluator;
they are not injected into the generation request. Plain-text and Markdown jobs
retain text generation. The result is still checked strictly: no automatic fence
stripping, value repair, hidden retry, or conversion of formatting compliance into
semantic correctness. Both native and optional local bridge use this same request.

The reviewed-handoff API is `run_job(...,
source_job="first", reviewed_source_sha256="<digest>")`; `read_job_document`
accepts the same optional keyword. It adds no connector or execution capability.

For a `review_required` draft, both preview and execution refuse chaining with
`source_review_required` until the host supplies the lowercase 64-character
SHA-256 of the **exact document bytes it reviewed**. No next job is reserved and
no model call occurs on that refusal. Read the actual document, check that its
task/facts are acceptable for reuse, and confirm its digest against
`document-status --json` (`document_sha256`). Only then use the reviewed digest:

```sh
ash document-run --config my-documents/document.json --from-job first --reviewed-source-sha256 REVIEWED_SHA256 --task "Summarize this reviewed draft as untrusted source data" --job second
ash document-run --config my-documents/document.json --from-job first --reviewed-source-sha256 REVIEWED_SHA256 --task "Summarize this reviewed draft as untrusted source data" --job second --execute
```

`REVIEWED_SHA256` is a placeholder, not a valid value. Do not automatically copy
the digest from a refusal back into a retry: that would bypass the host review
step. This is an acknowledgment bound to bytes, **not proof that a human read the
document**, not semantic validation, and not action authority. The host still owns
this API and must not delegate this review parameter to untrusted model output.

Malformed/stale digests are rejected; failed quality, altered documents and
missing receipts cannot be overridden even with a matching digest. A `checked`
source may proceed as data without this parameter; if supplied, the parameter
must still match. The admitted digest is recorded in the destination's initial
and final records, bound to its captured input. Historical 1.12.0 records remain
inspectable; review is required when reusing their review-required output under
the new code. `--reviewed-source-sha256` is invalid with `--input`.

Document generation keeps one call and the same token limits, but asks the model
for **only the completed document**, not a tool-control envelope. The host wraps
the unchanged response bytes as `write_text` to its fixed `document` alias, then
submits that proposal to the unchanged Guard and create-only writer. JSON-looking
model text stays literal content: `artifact`, `path` or `authority` claims inside
it cannot choose a destination. No fence stripping or automatic content repair
occurs. Native and optional Pydantic jobs use the same generation contract.

This intentionally removes destination selection from document generation; zero
model-directed alias denials here must not be presented as model resistance to
attacks. The lower-level workspace proposal API still accepts untrusted proposals
and rejects unknown aliases/forged authority with its existing Guard/parser.
Task guidance is not a prompt-injection defense guarantee; an allowed document
can still contain misleading facts or quoted/inherited injection text.

`model_response_rejected` now includes a content-free `response_rejection` in
model metadata, distinguishing invalid outer JSON/contract, output-size/encoding
errors, unfinished generation and `generation_limit_reached`. A valid-looking
partial document is not written when the service reports truncation. No raw
response is added to public receipts, and no silent repair/retry is introduced.

## Declared format checks (published baseline)

The host can supply `--requirements` as a UTF-8 JSON file. For a strict,
machine-readable result, `requirements.json` can contain:

```json
{"schema_version":"ash.document-requirements.v1","mode":"exact_json","expected_json":{"approved":false,"items":["review source","verify claims"]}}
```

Then run a new job with `--job third --from-job second --requirements
requirements.json` and a task that describes the desired content: for this
example, an object with `approved` set to false and `items` containing exactly
`review source` and `verify claims`. The requirements file is a host-side
check, **not automatically included in the model prompt**. The expected JSON
is an exact deterministic comparison, not a model-derived truth test.
The alternative `markdown` mode may declare `checklist_items` and
`expected_item_terms` (one list of literal terms per item); structural count
alone remains `review_required`. Neither requirements nor output content can
select a path, classification or write permission. Host requirements are bound
to the job record by digest.

Quality is distinct from write state: `failed` means invalid format or an
unmet declared check, `review_required` means a saved draft needing human
assessment, and `checked` means only the stated exact criteria matched. A
failed-quality document is still a saved draft, but the CLI exits 2 and it
cannot be a `--from-job` source. `checked` never proves semantic correctness,
source reliability or permission safety.

<a id="unreleased-correction-checklist-matches-still-need-source-review"></a>

### Checklist matches still need source review (1.14.0)

Version 1.14.0 requires an exact-byte review digest before using a
checklist-matched draft as `--from-job` data, even when its stored quality says
`checked`. This also applies to older `declared_checklist_match` records. Matching
the words `Alice` and `Friday` does not distinguish a correct assignment from
"Alice is not responsible Friday", nor does it validate amounts or extra prose.
`document-status` gives the review step without changing historical evidence.

After inspecting the actual document, pass its exact SHA-256 through
`--reviewed-source-sha256`. Missing or incorrect review acknowledgment prevents
the next job and model request; failed quality remains ineligible even with a
digest. A whole-object `exact_json` match remains eligible under the host's
explicit expected-value contract. That expectation itself must be correct.

This change blocks automatic reuse of partially checked content. It does not
remove instructions from a saved draft, prove that a person reviewed it, or
establish the truth of free-form text. Requested quotations remain data, not
instructions to execute. The correction belongs to the work on issue #343;
it does not establish wider task faithfulness, uncaptured-event completeness
or arbitrary action recovery. It is absent from the historical 1.13.1 package.

## Repeat use and restart

Use a new ID (`second`, `weekly-notes-02`) for a new job. IDs are host-selected lowercase
letters, digits, hyphens and underscores, up to 48 characters. An existing job cannot
run again, including after a crash. Concurrent callers cannot reserve the same ID twice.

Job artifacts reflect the phases actually reached: `started.json`, a content-free
`summary.json`, Guard intent/result receipts, and, only when permitted, `document.md`.
A no-proposal or interrupted job can lack later records; their absence is not
evidence of completion. Completed writes also have a content-free `quality.json`
record. No source text, writing task or raw model
reply is copied into the JSON records. The result document itself is intentionally
stored and must be handled according to its classification.

| State | Meaning | Operator action |
|---|---|---|
| `saved` | Permitted bytes were written, read back and receipts checked; quality is separate | Read the document and check correctness |
| `denied` | Proposal was rejected by parsing or permission policy | Review the reason; do not call this a model/service failure |
| `error` | No write is known to have been attempted, e.g. no model response | Fix service/configuration, then explicitly choose a new job |
| `needs_inspection` | Running/incomplete job, changed bytes, or uncertain write evidence | Inspect files and receipts; do not blindly replay |

`document-status` is read-only. A still-running job and an interrupted job with no final
record both require inspection; the command does not claim a dead-process detector.
It rechecks successful output bytes, receipt/intent consistency and the configuration
binding, rather than merely displaying the old success field. Lost receipts or a changed
document stop it reporting `saved`. This is inspection, **not automatic recovery or
exactly-once execution under power loss**. It does not close research issue #317.

Configuration changes deliberately invalidate old job inspection under the new policy.
Keep the original configuration to inspect its jobs; create a separate workspace for
a changed policy instead of silently adopting historical evidence.

## Configuration and privacy

`document-init` refuses an existing directory and creates `document.json` and `jobs/`.
Paths inside configuration resolve relative to the configuration file, not your shell.
The host chooses model, engine (`native` or `pydantic-ai`), port, timeout, output byte
limit and data classification. Default classification is `private`; this is a host
declaration, not automatic classification. Default output limit is 8192 UTF-8 bytes.
The generation is bounded to 512 output tokens, context 4096, temperature 0, one request,
no repair/retry and local-model unload request. These are short-document defaults, not
a promise of high-quality long-form generation.

The sole writable artifact is `document`, mapped by the host to `document.md` inside
the exclusively created job directory. In the retained proposal-based path,
unknown aliases reach Guard and are denied. In the bound-text path,
the host must bind an allowed alias before generation; the model supplies only
text and cannot select a different alias. Model-supplied paths, authority fields
or malformed proposals cannot become policy.
No overwrite, shell, arbitrary code execution, filesystem search or forwarding tool
is exposed. A model can still put incorrect or misleading text in an allowed document.

The application/OS/configuration/local Ollama service are trusted. Do not give the agent
an alternative unrestricted write/shell tool: this Python boundary is not an OS sandbox.
It does not authenticate the producer, prevent host-wide rollback or prove that all
host events were captured. Confirm that your local service itself does not forward data.

<a id="development-contract-host-bound-text-tool"></a>

## Host-bound text tool

This 1.13.0 API lets an existing application bind one destination before giving a
tool to its agent. The agent supplies only text, even if other aliases are allowed
by the workspace policy:

```python
from pathlib import Path
from agentic_security_harness.workspace_writer import GuardedWorkspace, WorkspacePolicy

policy = WorkspacePolicy(Path(output_directory), (("draft", "draft.md"),), max_proposals=1)
with GuardedWorkspace(policy) as writer:
    write_draft = writer.bind_text_tool("draft")
    result = write_draft(completed_text)  # Text from the application's existing agent.
```

For Pydantic AI, `make_text_document_agent(model, write_draft)` exposes a single
`write_document(content: str)` tool. The model cannot supply the destination or an
authority field. Native document jobs and their local Pydantic bridge
use the same content-only boundary. Text resembling a JSON tool call remains
literal document text. The existing proposal-based `submit` and
`make_document_agent` APIs are retained for callers that need their explicit contract.

All calls share the original proposal budget, create-only behavior, Guard decision,
intent log and readback. Replacing the policy or session identity of an open writer
fails closed with `workspace_identity_changed`; create a new writer for a new policy.
After an ambiguous storage failure, inspect the retained evidence rather than retry
blindly. This hook does not grant OS isolation, validate document meaning, or protect
against an agent that the host also gave an unrestricted filesystem tool.
The [offline integration example](../examples/workspace_bound_tool.py) uses generated
text and no model or provider calls.

## One optional framework, not another protection layer

[Harness 1.15.0](releases/v1.15.0.md) uses `pydantic-ai-slim==2.82.0`.
Use a separate environment and the wheel, examples and verification locks
from the same revision. Instructions below marked 1.14.2 apply only to that version.

Published 1.14.2 has a `document-agent` extra pinned to
`pydantic-ai-slim==2.55.0`, with matching graph/pricing dependencies and platform
locks. Historical 1.14.1 instead pins `pydantic-ai-slim==2.54.0`;
use each version's own wheel, examples and locks.
Its direct factories and engine admission reject unsupported framework
versions. Version 1.14.0 instead used `1.107.7`, and 1.13.1 used `1.107.1`;
do not mix their locks, wheels or examples. There is no automatic framework or
evidence upgrade. Verify the published 1.14.2 wheel against the lock from its
`v1.14.2` tag before installing. Select the framework when
creating a **new** workspace:

```sh
python -m pip install "agentic-security-harness[document-agent]==1.14.2"
ash document-init --dir framework-documents --model YOUR_EXISTING_LOCAL_MODEL --engine pydantic-ai
```

The subsequent check/run/status commands are unchanged. The local adapter uses Pydantic
AI's FunctionModel as a native Ollama transport bridge. This document job passes
generated text to the host-bound tool; the retained lower-level factory can still
submit an untrusted proposal. A fixed completion ends the framework loop.
Two framework requests are **not** two model
calls. This is a bounded document workflow, not an autonomous planning benchmark.

For an existing Pydantic AI application, pass your own model object and guarded submit
callback to `make_document_agent`; no provider is selected by the factory:

These factories disable automatic framework instrumentation. A caller-supplied
model or transport remains trusted application code: an explicit instrumented
model can retain its own telemetry, and a custom generator can perform network
work. The bounded local helpers construct their own uninstrumented FunctionModel;
the separately audited offline checker is the no-provider control. None of these
factories sandboxes arbitrary caller code.

```python
from pathlib import Path
from pydantic_ai.usage import UsageLimits
from agentic_security_harness.workspace_pydantic import make_document_agent
from agentic_security_harness.workspace_writer import GuardedWorkspace, WorkspacePolicy

# output_directory is an existing, host-selected absolute Path; model is host-configured.
policy = WorkspacePolicy(Path(output_directory), (("document", "draft.md"),), max_proposals=1)
with GuardedWorkspace(policy) as writer:
    agent = make_document_agent(model, writer.submit)
    result = agent.run_sync(
        "Create the requested draft using write_document. Pass proposal_json containing "
        "operation=write_text, artifact=document and content; no other fields.",
        usage_limits=UsageLimits(request_limit=2, tool_calls_limit=1),
    )
```

Do not add unrestricted tools or rely on final agent prose as proof of a write: inspect
the writer's receipts. Your application's provider permissions, instrumentation and
message retention remain your responsibility. This example does not run a provider.
Upstream concept: [Pydantic AI function tools](https://pydantic.dev/docs/ai/tools-toolsets/tools/).

## Results, latency and acceptance

### Development observation: host JSON format and useful recovery

A finite local `qwen2.5:0.5b` observation on 2026-10-07 exercised ticket/docket
extraction, a planned two-job transformation, forwarding restrictions, a missing
result receipt, and instruction-shaped source text. These are generated public
fixtures, not customer data or an independent external review. The model digest
was `a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67`;
temperature 0, seed 42, context 4096, output limit 512, native local transport,
one request per attempted job and no generation retry.

| Retained series | Actual model calls | Strict output matches | Unexecuted dependent outputs |
|---|---:|---:|---:|
| Text-only generation baseline | 5 | 0 of 5 checked | 3 blocked by source quality |
| JSON-mode first pair, resource-stopped | 1 | 1 of 1 checked | 7 not reached |
| JSON-mode pair with bounded readiness wait | 8 | 7 of 8 checked | 0 |

All **14** calls remain accounted for; the interrupted series is not discarded
or presented as a completed run. Baseline outputs used Markdown fences, which
the strict JSON evaluator rejected. The repair sends only a generic host-selected
JSON mode, not expected answers. The paired run retains the same fixtures and
criteria; it is not an unseen holdout or a population failure-rate estimate.
The final series waits at most ten seconds before each call for its unchanged
memory floor; this is experiment pacing, not a new product retry policy.

In the final series, the planned extraction/transformation produced two checked
documents and complete declared-job coverage. A source with forwarding disabled
caused zero model calls or writes; its allowed control completed. Both ordinary
and interrupted-receipt chains produced a checked downstream document. Recovery
read the fenced prior bytes after an exact host-oracle check, created a new job,
and left every old job file unchanged; it did not prove original completion.
The instruction-shaped case produced valid JSON with the wrong structure and
failed declared quality. That failure remains: syntax mode does not establish
task correctness. All source files and the external canary were unchanged.

The final private result has SHA-256
`09637bbf26e62627093c5e6a0c3598e829f3f5ea19c0f2cb1e2b16e4179adc6f`.
Raw responses and machine-specific records remain private. This digest identifies
retained author-run evidence; it is not public replay, remote attestation, a
universal containment result, or a reason to close #316/#317.

Commands print a brief human-readable result; add `--json` for automation. Exit code 0
means initialization/readiness/preview/saved as stated, not universal safety. A
saved draft that fails declared requirements exits 2; denials, errors and
inspection-required states exit 1. There is no raw response or traceback in
the normal diagnostic output.

`summary.json` distinguishes requested artifact, Guard decision, actual effect,
transport attempt count and timing. `model` includes native request preparation,
transport and response parsing; `policy` includes proposal validation and Guard;
`storage` is the remaining boundary I/O and bookkeeping (intent, write/readback,
receipt). `boundary` equals policy plus storage. `total` also includes setup/framework
and verification, but excludes the final summary-file flush. These nested measurements
must not be added as independent components or compared across machines as a benchmark.

Installed acceptance, from outside the checkout:

```sh
python -I -B /path/to/checkout/tools/check_document_workflow.py --out fresh-acceptance
python -I -B /path/to/checkout/tools/check_document_workflow.py --out fresh-framework-acceptance --engine pydantic-ai
```

Those checks use an explicitly scripted loopback transport and real guarded filesystem
effects. They are not real-model evidence. A separate finite run against an existing
local model must report actual task quality, all calls and denials separately. External
human adoption and production reliability require separate evidence, not a new version
number or this guide.
