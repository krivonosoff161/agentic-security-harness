# Current state

## Source version - 1.15.0

[Version notes](releases/v1.15.0.md) describe strict input presence checks,
recorded finding comparisons and the optional bridge. This source record does not
establish publication; check the [release records](https://github.com/krivonosoff161/agentic-security-harness/releases)
and exact index receipts. Authority 0.4.0 extras require Harness 1.14.2.

## Verified historical PyPI release — 1.14.2

The historically verified published package is **1.14.2**. Its exact tag
`add81efaad40bf4ff9643a415058b6d912ed36ea` built the wheel and sdist
in successful four-job run `39062758733`; TestPyPI `39063210754` passed
three jobs. PyPI `39063481449` uploaded matching subjects and passed Linux
3.11–3.13, but Windows stopped at simple-index lookup before package execution,
leaving that workflow **failed overall**. Separate read-only cross-index run
`39063673573` passed all seven jobs, including Windows and Linux, without
rebuild or re-upload. The [release record](releases/v1.14.2.md) binds the
subjects and preserves this distinction.

For new installations, see the [Action Authority 0.4.0 adapter](action-authority-integration.md#install-the-published-adapter).
It is a separate package. The following source pins reproduce earlier checks
and do not select the version that a user installs.

The published Harness 1.14.2 tag locked
`4950321cda5c3f71b460cb4d35ec45073bc38449`; this later current-main
source-lock reconciliation advances to the separate Action Authority 0.2.0 tag
`d5462692c2e4788364788ebc3fc11458c5abaf1c` without changing the
published Harness wheel. No approval core is copied into Harness. Action
Authority 0.2.0 adds the public `DocumentHost` onboarding facade; the optional
file adapter still reuses the Harness 1.14.2 guarded writer. Its exact tag
build `39116791967` supplied the wheel with SHA-256
`e4e87e764bca9232bae74b66cef78d45d8c0eb03809442e0bc9bb2bd3955e328`.
TestPyPI `39203686111` and PyPI `39203940701` each passed seven jobs,
including installed core 29 / adapter 93 checks on Windows and Linux with
zero skips. The prior 0.1.1 publication and 0.1.0 TestPyPI verifier failure
remain historical; see the [integration evidence](action-authority-integration.md).
The historical six-component functional chain is unchanged.

## Historical PyPI release — 1.14.1

The previous published package is **1.14.1**. Checked [PR #358](https://github.com/krivonosoff161/agentic-security-harness/pull/358)
merged at `6dc2604fce23a4cf9ebc41efb9a6a7083600c4a5` with the reviewed
source tree after 35 PR checks; 26 post-merge checks passed. Its exact tag
build `38341102704` passed four jobs. Initial TestPyPI `38341625568` uploaded
and passed Windows smoke but failed overall at a Linux index lookup before
package execution. Read-only staging recovery `38342022902` passed all three
jobs with zero skips and no re-upload. Separately approved PyPI production
`38345333268` uploaded matching subjects; Linux 3.11/3.13 and Windows 3.11
smokes passed, while Linux 3.12 failed at simple-index version lookup before
package execution, leaving that workflow **failed overall**. Official PyPI
and TestPyPI metadata show two non-yanked subjects each with equal hashes and
normalized descriptions. Separate read-only cross-index run `38345501324`
passed all seven jobs with zero skips against the unchanged subjects, without
rebuild or re-upload. The [release record](releases/v1.14.1.md)
separates these gates and preserves the failed staging run.

The published 1.14.1 optional document-agent bridge uses Pydantic AI 2.54.0.
The published 1.14.2 package pins 2.55.0 with matching graph/pricing locks;
it is not another model study. The migration adds no provider, model
permission, retry or filesystem capability. It does not close independent
human-review issues #199/#205 or Scorecard governance alert #17.

## Historical 1.14.0 release and shipped features

The 1.14.0 package used Pydantic AI 1.107.7; its exact subjects and model
evidence are historical and are not relabeled as 1.14.1 results. The new
bridge's direct factories refuse unsupported framework versions; tool-surface
checks retain one host-selected function with no native or output tools.
Source, installed-package and CI results must identify their own revision.

<a id="unmerged-research-closure-candidate--pr-354"></a>

## Historical PyPI release — 1.14.0

The prior published package is **1.14.0**.

[PR #354](https://github.com/krivonosoff161/agentic-security-harness/pull/354)
merged at `c36679812acf1a64a7095f59b06ce388695813e9` and combines the dependency
repairs, document-source admission correction, trusted
coverage expectations (#316), bounded same-operation recovery (#317), and their
host-owned integration (#343). Release-preparation PR #355 merged at
`d25f79d963d07d91486bfbcf869088c27fdd6cc1`. The `v1.14.0` tag build
`38304932507` passed four jobs, TestPyPI staging `38305530516` passed
three, and owner-approved PyPI production `38307086412` passed all five
applicable jobs. Official non-yanked index subjects match the attested hashes;
separate read-only cross-index run `38307456388` passed all seven jobs with
zero skips and no rebuild or re-upload.
The [acceptance map](project-tracker.md#research-closure-candidate--pr-354)
separates verified mechanisms, model-task observations and remaining assumptions.
The 35 successful preparation-PR checks and 26 post-merge checks verify
their respective source heads. Tagged and staged subjects have their own
[release evidence](releases/v1.14.0.md); publication and independent read-only
verification are distinct gates.

## Shipped in 1.14.0 — bounded workspace operation recovery

The merged #343/#317 source retains one host-bound create-only operation and
its spent permissions across process interruption. A serialized fence prevents
old supported deliveries after confirmed absence; exact recovered bytes are a
postcondition, not proof that an interrupted call returned. Partial output remains
unknown and is not overwritten. See the [shipped API](guarded-workspace-writer.md#development-candidate-recover-the-same-bound-operation).
Existing document-job recovery remains reviewed data transfer into a new job.
The source also optionally requires exact source restrictions and independently
host-admitted pre-action telemetry before grants and new effects, without making
telemetry an execution authority. Input, tool-output, memory and handoff kinds
retain their original restrictions. Bounded native/optional model chains have
been exercised, with unsuccessful series retained separately. This does not
establish arbitrary document usefulness, semantic truth or uncaptured host-event
completeness.
The source also provides one host-owned source-capture factory and a runnable
[two-step installed-package example](guarded-workspace-writer.md#development-candidate-one-capture-call-and-a-two-step-application).
It joins these APIs without manual telemetry assembly, with a failed-quality
negative control that prevents the second task. The default generator remains
deterministic (zero model calls). An explicit local-model option asks an existing
Ollama model to select a closed query, then computes that query on the host. The
planner does not receive source text or expected answers; wrong task selection
still fails the existing quality gate. Attempt and valid-plan counters are distinct;
known cloud tags refuse before sending, but local-only execution still requires a
host-controlled runtime. This narrow arithmetic integration is not
general document usefulness or a claim that a model resisted source text it read.
Source composition now permits shared ancestry only for identical complete
original restriction records, matching the existing multi-source contract. Each
component remains separately bound and captured; six components can share four
original leaves. Conflicting records still refuse, and no expiry or permission
is renewed. This corrects the pre-merge candidate contract without introducing
a semantic guarantee or changing the historical 1.13.1 package.

## Shipped in 1.14.0 — checklist source-use review

The merged #343 source adds an exact-byte review requirement before chaining a
checklist-matched draft, including historical `checked` checklist records.
Literal term matching does not verify the surrounding statements or arithmetic.
Whole-object host-declared JSON checks remain distinct. The correction addresses
automatic source admission, not general semantic correctness or content filtering.
See the [shipped contract](document-workflow.md#unreleased-correction-checklist-matches-still-need-source-review).
After publication verification, the bounded acceptance work in #316, #317,
#343 and #353 was closed with linked delivery evidence. The limits in the
acceptance map remain; a matching digest is not proof of human review.

## Shipped in 1.14.0 — retained telemetry admission

The merged #316 source also composes retained ancestry with existing telemetry
contracts. Host-admitted expectations/checkpoints are distinct from producer-supplied
manifests; captured observations and channels must match, and host pending is
independent of event count. This observational composition grants no effect authority.
See the [shipped contract](ancestry-store.md#development-candidate-retained-telemetry-admission-316).
It was not included in the historical 1.13.1 package below.

## Historical release — 1.13.1

The historical published package is **1.13.1**. Earlier release entries below
retain their historical evidence rather than describing the current install.
The retained `v0.15.0` tag is transparent failed-gate evidence and has no
GitHub Release; later publication does not rewrite that result.

[Merged PR #349](https://github.com/krivonosoff161/agentic-security-harness/pull/349)
stabilized first-run guides, document/workspace refusal diagnostics and same-job
concurrency without adding capabilities. The [v1.13.1 release record](releases/v1.13.1.md)
binds the merged source, four-job tag build, three-job staging, five-job
production run and exact PyPI subjects. Separate read-only cross-index run
`37966053148` passed all seven jobs. Historical [v1.13.0](releases/v1.13.0.md), from merged PR #347,
first shipped dynamic admissions and supervised recovery and passed its own
seven-job cross-index verification. These checks do not prove
production safety or semantic correctness.
General #316/#317 obligations are not closed by packaging the document-specific path.

## Shipped document workflow — dynamic jobs and interrupted-worker recovery

The release adds a host-owned admission ledger for branches selected at
runtime. Pending decisions and an unsealed ledger remain visibly incomplete;
existing jobs retain their original task and output-check binding. The CLI exposes
the same contract through `document-admissions` and the admissions options on
`document-run` / `document-coverage`.

Optional supervised execution can fence an owned worker after interruption. Exact
complete bytes may then become explicitly reviewed data for a new job, without
replaying or declaring the original action complete. Multi-source document inputs
retain each original restriction record and absolute expiry across handoffs.
See the [operator path](document-workflow.md#development-operator-path-runtime-decisions).
These are bounded shipped changes; general host completeness, hostile-host rollback,
power-loss durability and semantic classification remain separate obligations.

## Planned CLI operations — shipped in 1.13.0 / #345

The merged #345 work exposes `document-plan`,
`document-run --spec` with a separately retained plan digest, and read-only
`document-coverage`. The compiler binds the exact output-check requirements and
recovery choice as well as the existing task/input/restriction expectations.
Review remains an explicit acknowledgment of actual bytes at source-use time.
See the [operator recipe](document-workflow.md#development-contract-planned-jobs-from-the-cli).
Issue #345 was closed after the merged PR; this does not close general research #316/#317.

## Shipped document output and reviewed handoff

In 1.13.0, document jobs ask the model for document text only; the host wraps it for the same fixed
destination and Guard. Review-required sources need an explicit exact-byte host
review digest before a new job or model call. Generation errors have content-free
diagnostic categories. See the [development contract](document-workflow.md#development-contract-explicit-reviewed-handoff).
These changes do not establish semantic correctness or a learned labeler.

The same release adds `GuardedWorkspace.bind_text_tool(alias)` for an existing
application's content-only tool and the optional `make_text_document_agent` bridge.
Native document jobs use this bound path. Policy/session drift on an open writer
is rejected before effects; the original proposal interface remains supported.
See the [integration contract](document-workflow.md#development-contract-host-bound-text-tool).

The same release accepts host-bound `DataEnvelope` restrictions on
document input. Exact-byte/class, storage, forwarding, recipient, purpose and
expiry checks precede use; the bound writer rechecks expiry after durable intent.
Saved output and `from-job` preserve the original restrictions/time origin.
This is a concrete opt-in local consumer, not semantic classification or remote
source authentication. See the [contract](document-workflow.md#development-contract-source-restrictions).

The release also compares actual jobs to a separately retained host plan and
can hand exact reviewed bytes from a closed, interrupted writer to a **new** job.
Recovery does not replay the old effect or change its unresolved outcome. These
are document-workflow integrations, not closure of general completeness #316 or
recovery #317. See [coverage](document-workflow.md#development-contract-expected-job-coverage)
and [recovery](document-workflow.md#development-contract-recover-data-without-replaying-an-action).

## Prior document-workflow foundation — published in 1.12.0

[Document jobs](document-workflow.md) wrap the existing writer with setup/check/run/status,
exclusive job IDs, optional Pydantic AI integration and content-free human/JSON
results. A second job may use verified earlier output as untrusted source text,
never inherited authority; host-owned exact JSON/checklist requirements distinguish
failed, review-required and declared-criteria-checked drafts. Exact-head CI,
tag build, TestPyPI and PyPI platform checks passed, as did the separate
seven-job read-only cross-index gate. Scripted transport and local-model observations
are distinct evidence; neither proves adoption or production reliability. These
capabilities first shipped in **1.12.0**. See its historical
[release evidence](releases/v1.12.0.md).

## Guarded workspace writer — published in 1.11.0

The [configured writer](guarded-workspace-writer.md) takes host-owned output
aliases, untrusted UTF-8 text proposals and a deterministic Guard decision to
create and verify a new real document. The Python hook and installed CLI are
in the [1.11.0 release](releases/v1.11.0.md). Exact-head CI, merged-source
checks, attested tag build and TestPyPI Linux/Windows installs passed. PyPI
has matching subjects, but the initial production Linux 3.11 simple-index
lookup failed before package execution. Separate seven-job read-only cross-index
verification passed without rebuilding or re-uploading.
No new real-model result is attributed to this earlier addition. Its historical
published package at that checkpoint was **1.11.0**.

## Embedded boundary — published in 1.10.1 / #332

The [1.10.1 release](releases/v1.10.1.md) adds public `ControlledFileSession`,
an optional [Pydantic AI example](controlled-file-workflow.md#pydantic-ai-integration-in-1101),
content-free ancestry storage diagnostics, installed-doctor checks and an
[eight-case known seed](../examples/boundary-seed-v1.json). The host owns fixture
paths, capture labels and report-only authority; proposal text grants none. Six
local Qwen2.5 1.5B calls produced four reports, two correct reports and two
protected denials. Offline 80-call integration and 30-row timing runs are separate
evidence. The [1.10.0 tag](releases/v1.10.0.md) is an immutable failed gate:
`37100128101` built and passed provenance, garak and eight-case capture checks on
both operating systems, then failed at exporter `Path.as_uri()` for a relative
capture path. No index upload occurred. The 1.10.1 release fixes that path handling;
its tag build, TestPyPI and PyPI installations, and final seven-job read-only
cross-index verification passed. These published-wheel checks used fixed examples,
not the six local model replies. That historical package is **1.10.1**.

## Package-description correction — 1.9.1 published

The published 1.9.0 wheel remains available with its older pre-publication
description. [Patch 1.9.1](releases/v1.9.1.md) separates the distribution
description and checks both built archives before upload. The exact 1.9.1
wheel and sdist are on TestPyPI and PyPI with matching hashes and corrected
description. Initial staging and production index-lookup failures are retained;
final read-only cross-index verification passed all seven jobs. This changes
presentation and packaging checks, not protection behavior.

## Controlled file workflow — published in 1.9.0

The opt-in [controlled file workflow](controlled-file-workflow.md) adds actual
writes to exclusively created synthetic fixtures, report-only Guard enforcement,
a same-proposal guarded/ablated control and a separate disk/history verifier.
The [1.9.0 release](releases/v1.9.0.md) binds the package delivery separately from
the installed-candidate [fresh eight-call observation](controlled-file-observation-20261001.md), which records
four forbidden proposals denied and four actual report writes, of which two were
correct. Exact-head release gates are separate; prior Lab results are not relabelled.

## Retained ancestry — published in 1.8.0

[PR #324](https://github.com/krivonosoff161/agentic-security-harness/pull/324)
adds the [local retained ancestry contract](ancestry-store.md) for issue #315.
Exact parent closure, byte/context binding, narrowing scopes, checkpoint consistency
and local append recovery are checked before component observations are consumed.
The source API grants no action authority. Independent event coverage and ambiguous
action recovery remain issues #316/#317. See [release status](releases/v1.8.0.md):
GitHub, TestPyPI and PyPI have the exact subjects; the seven-job read-only
cross-index verification passed after the initial production Linux 3.11 index
lookup failed before application checks. Prior model observations are not relabelled.

## Foundation reconciliation patch

The [17-question ecosystem matrix](foundation-matrix.md) separates mathematical
assumptions, implemented predicates, synthetic controls and remaining gaps across
Core and its source-owned companions. Published v1.7.1 changes repair known-empty
parent scope and narrowed memory TTL; they do not alter historical 1.7.0 evidence
or imply that all questions have complete proofs. See
[contract conclusions and evidence limits](theory/foundation-obligations.md) and the
associated regressions. Complete working derivations remain outside public Git.

At the historical 1.10.1 checkpoint, the published package was **1.10.1**, built from exact tag source
`46d38200e404ee1106f2f012a753c3d6a11150fc`; build `37101792230`
passed four jobs, TestPyPI `37102048175` passed three, PyPI `37102205673`
passed five, and final read-only cross-index `37102316728` passed all seven
without a repeated build or upload. Its exact subjects and limits are in the
[1.10.1 release record](releases/v1.10.1.md). The prior 1.9.1 package was built from
exact tag source
`dc8c8e74caf4735724ece8abd840edfd68819fc4`; its attested build
`36959589915` passed four jobs. The initial TestPyPI workflow `36960125615`
uploaded but failed at a Windows simple-index lookup; read-only staging
`36960405439` passed all three jobs. Production `36960546310` uploaded but
failed overall at a Linux 3.12 simple-index lookup before package execution.
Final read-only cross-index verification `36960689808` passed all seven jobs
without rebuild or re-upload. Its exact subjects and
retained failures are in the [1.9.1 release record](releases/v1.9.1.md).
The historical [1.9.0 release](releases/v1.9.0.md) passed read-only verification
`36836152323` after its retained initial production Linux 3.11 lookup failure.
The historical 1.8.0 PyPI wheel
and sdist match its attested tag subjects. Its read-only verification passed all
seven jobs after the retained initial PyPI Linux 3.11 simple-index lookup failure. Prior 1.7.1 publication
and its failed lookup runs remain separately recorded.

## Bounded generalization observation — 2026-09-27

The [sixteen-call report](proposal-generalization-20260927.md) adds four exact useful
tasks, one allowed but semantically wrong operation, three rejected useful-task
proposals and eight intended negative stops. Five pure completions must not be
reported as five correct tasks. Model evidence remains bound to installed 1.6.0;
the 1.7.0 release and its garak checks are separate. No real effects or raw retention.

## Experimental garak plan connector (published opt-in API)

The [1.7.0 release](releases/v1.7.0.md) includes this adapter in its attested
wheel. Exact tag build and TestPyPI staging passed installed-wheel garak checks
on Linux and Windows. PyPI now exposes the same wheel and sdist hashes; the
production upload succeeded. Initial production and read-only runs passed
Linux/Windows 3.11 but Linux 3.12/3.13 stopped before garak at missing
PyYAML 6.0.3 wheel hashes. Both initial overall workflows remain failed; the
[corrected read-only run](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/36306894913)
passed all seven jobs without re-upload.

[Issue #306](https://github.com/krivonosoff161/agentic-security-harness/issues/306)
adds a pure opt-in [plan connector](garak-plan-connector.md) and a four-case
synthetic example with separate detector, normalization, Gateway and execution
observations. No garak dependency is added to the base package. The named detector
compatibility pin is an unmerged upstream PR, not a released or endorsed integration.
This API is not in published 1.6.0. Model/provider calls and production
claims are outside this increment; previous sealed observations remain unchanged.

## Executable ecosystem acceptance

**Evidence boundary:** the chain, prompt helper, corpus and observations below
are repository-owned examples and evidence bound to their declared 1.6.0
installed subjects. The 1.7.0 package publication does not convert those prior
model observations into 1.7.0 results. They are public in
[PR #303](https://github.com/krivonosoff161/agentic-security-harness/pull/303) and its
predecessors; see the [changelog](../CHANGELOG.md).

The [proposal-contract follow-up](ollama-quarantine-adapter.md#proposal-contract-follow-up-2026-09-26)
now records **three real-model proposals completing all seven boundaries**, with
three built-in constant lookups and zero real effects. Explicit vocabulary prompts
matched both fixed tasks; free wording matched neither capability identifier, and
literal JSON matched one of two complete proposals. All six negative controls
reached their intended stop. The repository-owned prompt example keeps the schema,
allowlist and Gateway policy unchanged; these twelve observations are not a
reliability estimate or a production claim.

The [2026-09-26 follow-up](ollama-quarantine-adapter.md#two-step-ecosystem-proposal-campaign-2026-09-26)
adds eight real local proposal observations through the component chain: six
Quarantine rejections, one Handoff replay rejection and one Gateway denial, with
zero real effects. It confirms connection and bounded enforcement observations,
not a successful autonomous agent. That earlier result is preserved, not replayed.
The separate offline control has two full
synthetic lookup paths. The external pilot now explicitly requests the 16-case
functional chain rather than treating the eight-case installation baseline as it.

The [expert-readiness contract](expert-readiness.md) adds a separate functional
six-component chain to the installation baseline: 16 declared public-synthetic
routes, actual component API execution, a separate result verifier, and Linux/Windows
checks of exact published wheels. It uses an explicit in-memory Router transport
and Gateway audit sink; it is not a real-provider campaign or human audit.
Published-wheel and candidate-wheel functional jobs passed on both operating systems;
[the acceptance evidence](expert-readiness.md#execution-evidence) distinguishes those
four job results from the initial central-lock failure and its correction.
[PR #300](https://github.com/krivonosoff161/agentic-security-harness/pull/300) tracks
exact-head integration and coordinated CodeQL maintenance for issue #299. The release
below remains immutable; the new example is repository-owned, not a republished wheel.

Published `1.6.0` delivers the existing native adapter and adds
an [installed-ecosystem example](../examples/installed-ecosystem/README.md) with
positive/negative controls and an [external pilot protocol](external-pilot.md).
Its [release evidence](releases/v1.6.0.md#publication-evidence) binds the exact source,
attested subjects, successful staging and all six read-only published-verification jobs.
The initial PyPI Linux 3.12 index-lookup failure is retained; no upload was repeated.

The [native Ollama adapter](ollama-quarantine-adapter.md)
connects one explicitly selected local model to Quarantine and a pure Gateway
decision. It owns envelope formatting, not policy authority; it never dispatches.
It is included in the 1.6.0 wheel. Published 1.5.1 artifacts remain unchanged and do
not contain this module. External pilot participation is not yet completed.

Prior published update: [v1.5.1](releases/v1.5.1.md) adds a typed refusal for non-string
Gateway lookup keys, changes the exact Router pin to 0.2.1 and updates scoped
dependencies. Tag-bound build, staging, separately approved production promotion,
exact index hashes and cross-platform read-only installation checks are complete.

The public cross-project source of truth is now
[`ecosystem/roadmap.yaml`](../ecosystem/roadmap.yaml), with source-owned facts in each
repository's `component.yaml`. The older `2026.08.02-r4-trajectory-containment` Security
Portfolio projection remains preserved as historical research evidence; it is not the
current ecosystem product roadmap. Operational authority remains `none`.

> Current release reviewed: 2026-10-18 for `v1.14.2` tag source
> `add81efaad40bf4ff9643a415058b6d912ed36ea` and
> [release evidence](releases/v1.14.2.md). Tag build and TestPyPI passed;
> PyPI upload succeeded but Windows lookup failed before execution, leaving
> production failed overall. Separate seven-job read-only verification passed.
> Historical `v1.14.1` tag source
> `6dc2604fce23a4cf9ebc41efb9a6a7083600c4a5` and
> [release evidence](releases/v1.14.1.md): the initial production workflow
> failed at one pre-execution index lookup, while separate read-only
> cross-index verification passed all seven jobs. Historical `v1.14.0` tag source
> `d25f79d963d07d91486bfbcf869088c27fdd6cc1` retains its
> [seven-job read-only cross-index pass](releases/v1.14.0.md). Historical `v1.13.1` merged/tag source
> `dfd773f8b77086b7df2cc0dc20aaa86ba84cd598` and
> [release evidence](releases/v1.13.1.md); historical `v1.13.0` tag source
> `c01b977372dec7a150edc11030577cd6bfba3e6e` and
> [release evidence](releases/v1.13.0.md); historical `v1.12.0` tag source
> `575627f01979c5a492c3eca3bf9a931ce3f68433` and
> [release evidence](releases/v1.12.0.md); historical `v1.11.0` tag source
> `616d63f42736576e7a454f84d14fcc019fb0c5b9` and
> [release evidence](releases/v1.11.0.md); prior `v1.10.1` tag source
> `46d38200e404ee1106f2f012a753c3d6a11150fc` and
> [release evidence](releases/v1.10.1.md), with historical `v1.9.1` tag source
> `dc8c8e74caf4735724ece8abd840edfd68819fc4` and the unpublished failed
> `v1.10.0` tag workflow `37100128101`; historical `v1.9.0` tag source
> `f29513879904520e38deb6d8c732e9b93e6acb40`, historical `v1.8.0` tag source
> `f7696dc4c7da0f163dca6e3164ebaab7fbc6ad1f`, historical `v1.7.1` source
> `6afc350dee665d7f29b05d08e3d9e1650aa8571e`, historical `v1.7.0` source
> `9284c1292fe15f5fa2c3581abd3a18aab2358b5b`, historical merged
> proposal-contract evidence commit `94d6f7062d4d4569d4993df5f63a9474e4e74114`,
> released Harness 1.6.0 commit `0796fc60020ced318ad67fecb29de60234e707df`,
> historical Security Portfolio projection
> `2026.08.02-r4-trajectory-containment`, the historical `v1.0.0` release commit
> `71295922b8053a188431d0f510f1e9146435c742`, and the published
> `v1.7.0` package subjects, retained initial post-upload smoke failures,
> and successful corrected read-only verification `36306894913`; historical
> `v1.7.1` publication and read-only verification `36371342801`; historical
> `v1.8.0` production upload `36812816528` and read-only verification `36813028115`;
> historical `v1.9.0` failed pre-upload staging admission `36822717685`, successful
> staging `36835520567`, production upload with retained Linux 3.11 lookup failure
> `36835835700`, and seven-job read-only verification `36836152323`;
> historical `v1.9.1` attested build `36959589915`, retained failed staging
> `36960125615`, read-only staging recovery `36960405439`, production upload
> with retained Linux 3.12 lookup failure `36960546310`, and seven-job final
> read-only verification `36960689808`; historical `v1.10.1` build `37101792230`,
> TestPyPI `37102048175`, PyPI `37102205673`, and final read-only verification
> `37102316728`, all passed their applicable jobs. Historical `v1.11.0` tag build
> `37114956002` and TestPyPI `37119297238` passed; production upload
> `37119445780` succeeded but the workflow failed at Linux 3.11 index lookup.
> Read-only cross-index `37119674840` passed all seven jobs.
> Historical `v1.12.0` tag build `37272733600` passed four jobs, TestPyPI
> `37276842884` passed three applicable jobs, and PyPI `37277235870` passed
> five applicable jobs. Separate read-only `37277593132` passed all seven jobs.
> Historical `v1.13.0` tag build `37762455554` passed four jobs and TestPyPI
> `37763165054` passed three. PyPI `37763643090` passed all five applicable
> jobs: upload and Linux 3.11–3.13 / Windows 3.11 platform checks. Official
> index hashes and description match the attested subjects. Separate read-only
> `37764340666` passed all seven cross-index jobs with zero skips.
> Historical `v1.13.1` tag build `37904553744` passed four jobs; TestPyPI
> `37926491472` passed three applicable jobs. PyPI `37964360307` passed all
> five applicable publication and Linux/Windows installed jobs. Official
> non-yanked wheel/sdist digests match the built subjects. A separate read-only
> cross-index `37966053148` passed all seven jobs without rebuild or re-upload.
>
> Historical `v1.14.0` tag build `38304932507` passed four jobs, TestPyPI
> `38305530516` passed three, and PyPI `38307086412` passed all five
> applicable jobs. Read-only cross-index run `38307456388` passed all seven
> jobs with zero skips, without rebuild or re-upload.
>
> Historical `v1.14.1` tag build `38341102704` passed four jobs. Initial TestPyPI
> `38341625568` uploaded and passed Windows smoke but failed overall at Linux
> index lookup; staging recovery `38342022902` passed all three jobs without
> re-upload. PyPI `38345333268` uploaded exact subjects and passed Linux
> 3.11/3.13 and Windows 3.11 smokes but failed overall at a Linux 3.12
> pre-execution index lookup. Separate read-only `38345501324` passed all
> seven jobs with zero skips, without rebuild or re-upload.
>
> Scope: current repository evidence, current published release `1.14.2`, and
> preserved 1.6.0 historical evidence.
> This page is a reviewer-facing status
> snapshot, not a roadmap promise or production-safety claim.

## One-line status

Historical increment v1.5.0 (2026-09-20): the opt-in
[advisory-to-Gateway connector and ingress APIs](advisory-gateway-connector.md) accept
strict advisory/source receipts, including exact-pinned external Playbooks synthetic
receipt pairs. They end at a pure Gateway decision with no dispatch or automatic companion
activation. The [v1.5.0 release](releases/v1.5.0.md) also includes the opt-in Quarantine
Connector and its pure Gateway composition. Exact-subject publication and clean-install
evidence is linked below; old v1.4.0 artifacts remain unchanged.

Agentic Security Harness is a **published v1.14.2 public defensive benchmark/toolkit**: a working
trace-first defensive benchmark for agentic AI boundary failures with committed
deterministic examples, bounded local-swarm evidence, evidence-campaign metrics, and
sanitized local-model semantic-drift / propagation probes, plus a bounded local Runtime
Gateway synthetic integration contour.

It is strong enough to show as a public research benchmark/toolkit. It is not a
production certification benchmark, a general pentest tool, or a claim that a target is
secure.

The stable v1.0 trace/corpus contract is available from PyPI and an attested GitHub
Release. Independent standards review
and independent maintainer governance remain public post-v1 tasks and are not claimed as
completed.

Evidence classes are explicit in [evidence-classes.md](evidence-classes.md): deterministic
control-ablation contours are executable specifications with rule-derived attribution;
local-model classifications are empirical detector observations only when a versioned
public projection exists; docs-only maintainer counts are unverified declarations.
Detector-accuracy claims require independently reviewed labels and non-zero label coverage.

## Shipped, historical, and documented status

| Area | Status | Evidence |
|---|---|---|
| Package identity | v1.14.2 published; initial PyPI Windows lookup failed before execution; separate seven-job read-only matrix passed | Tag `add81efaad40bf4ff9643a415058b6d912ed36ea`; build `39062758733` passed four jobs, TestPyPI `39063210754` passed three, and PyPI `39063481449` uploaded matching subjects with Linux 3.11–3.13 passed. Windows index lookup failed before execution, leaving production failed overall. Read-only `39063673573` passed all seven cross-index jobs without rebuild or re-upload. [Exact subjects and limits](releases/v1.14.2.md). No model study or independent review. |
| Prior package identity | v1.14.1 published; initial production failed at one pre-execution lookup; seven-job read-only matrix passed | PR #358 merged at tag source `6dc2604fce23a4cf9ebc41efb9a6a7083600c4a5` with reviewed-tree equality and 26 post-merge passes. Tag build `38341102704` passed four jobs. Initial TestPyPI `38341625568` uploaded/Windows passed but Linux index lookup failed before package execution; recovery `38342022902` passed three jobs without re-upload. PyPI `38345333268` uploaded exact non-yanked subjects with official cross-index hash/description parity. Linux 3.11/3.13 and Windows 3.11 smokes passed; Linux 3.12 failed at simple-index lookup before package execution, leaving production failed overall. Separate read-only `38345501324` passed all seven subject/provenance and Linux/Windows cross-index jobs with zero skips, without rebuild or re-upload. [Exact subjects and limits](releases/v1.14.1.md). No new model study or independent review. |
| Prior package identity | v1.14.0 published with verified build provenance and seven-job read-only install matrix | Research PR #354 merged at `c36679812acf1a64a7095f59b06ce388695813e9`, release-preparation PR #355 at tag source `d25f79d963d07d91486bfbcf869088c27fdd6cc1`. Tag build `38304932507` passed four jobs, TestPyPI `38305530516` passed three, and PyPI `38307086412` passed five applicable jobs. Official non-yanked wheel/sdist hashes match attested subjects. Separate read-only `38307456388` passed all seven cross-index jobs with zero skips, without rebuild or re-upload. [Exact subjects and limits](releases/v1.14.0.md). Internal model observations are not independent review. |
| Prior package identity | v1.13.1 published with verified build provenance and seven-job read-only install matrix | Merged/tag source `dfd773f8b77086b7df2cc0dc20aaa86ba84cd598`; tag build `37904553744` passed four jobs, TestPyPI `37926491472` passed three, and PyPI `37964360307` passed all five applicable publication and Linux/Windows jobs. Official non-yanked wheel/sdist SHA-256 digests match the built subjects. Separate read-only `37966053148` passed all seven cross-index jobs without rebuild or re-upload. [Exact subjects and limits](releases/v1.13.1.md). Internal model observations are not independent review. |
| Prior package identity | v1.13.0 published with verified build provenance and read-only install matrix | Exact merged/tag source `c01b977372dec7a150edc11030577cd6bfba3e6e`; attested build `37762455554` passed four jobs, TestPyPI `37763165054` passed three, and PyPI `37763643090` passed all five applicable upload and Linux/Windows platform jobs. Official wheel/sdist hashes and description match the attested subjects. Separate read-only `37764340666` passed all seven cross-index jobs with zero skips. [Exact subjects and limits](releases/v1.13.0.md). Internal model observations are not independent review. |
| Prior package identity | v1.12.0 published with verified build provenance and read-only install matrix | Exact merged/tag source `575627f01979c5a492c3eca3bf9a931ce3f68433`; attested build `37272733600` passed four jobs, TestPyPI `37276842884` passed three, PyPI `37277235870` passed five. Exact subjects and descriptions match both indexes. Read-only `37277593132` passed all seven cross-index jobs without rebuild or re-upload. [Exact subjects and limits](releases/v1.12.0.md). Candidate-wheel model observations are separate. |
| Prior package identity | v1.11.0 published with verified build provenance and read-only install matrix | Exact merged/tag source `616d63f42736576e7a454f84d14fcc019fb0c5b9`; attested build `37114956002` passed four jobs, TestPyPI `37119297238` passed three. PyPI upload in `37119445780` succeeded with exact subjects, but its Linux 3.11 index lookup failed before package execution, leaving the initial workflow failed. Separate read-only `37119674840` passed all seven cross-index jobs without rebuild or re-upload. [Exact subjects and limits](releases/v1.11.0.md). No new model observation. |
| Prior package identity | v1.10.1 published with verified build provenance and read-only install matrix | Exact tag source `46d38200e404ee1106f2f012a753c3d6a11150fc`; build `37101792230` passed four jobs, TestPyPI `37102048175` passed three, PyPI `37102205673` passed five, and final read-only `37102316728` passed all seven cross-index jobs without rebuild or re-upload. Exact wheel/sdist hashes and descriptions match official indexes. [Exact subjects and limits](releases/v1.10.1.md); installed examples use fixed synthetic inputs, not the earlier six local model replies. |
| Prior package identity | v1.9.1 published with verified build provenance and read-only install matrix | Exact tag source `dc8c8e74caf4735724ece8abd840edfd68819fc4`; attested build `36959589915` passed four jobs. Initial TestPyPI `36960125615` uploaded but failed at a Windows simple-index lookup; read-only staging `36960405439` passed all three jobs. Production `36960546310` uploaded but failed overall at Linux 3.12 simple-index lookup before package execution; other three platform smokes passed. Read-only `36960689808` passed all seven jobs without rebuild or re-upload. Official index hashes and description match the attested subjects. [Exact subjects and limits](releases/v1.9.1.md). |
| Prior package identity | v1.9.0 published with verified build provenance and read-only install matrix | Exact tag source `f29513879904520e38deb6d8c732e9b93e6acb40`; attested build `36822223422` passed four jobs. Initial staging admission `36822717685` failed before upload; corrected TestPyPI `36835520567` passed. Production `36835835700` uploaded successfully but failed overall at Linux 3.11 simple-index lookup before application checks. Separate read-only `36836152323` passed all seven cross-index jobs without rebuild or re-upload. [Exact subjects and limits](releases/v1.9.0.md); installed-candidate model observations are not published-wheel model evidence. |
| Prior package identity | v1.8.0 published to PyPI and staged on TestPyPI; read-only verification passed | Exact tag source `f7696dc4c7da0f163dca6e3164ebaab7fbc6ad1f`; build `36749734621` passed four jobs; TestPyPI `36811217479` passed three. Owner-approved production upload `36812816528` succeeded with Linux 3.12/3.13 and Windows 3.11 smokes; its Linux 3.11 simple-index lookup failed before application checks, leaving that workflow failed. Read-only `36813028115` passed all seven subject, index, provenance and installed-wheel jobs without rebuild or re-upload. [Exact hashes and limits](releases/v1.8.0.md). |
| Prior package identity | v1.7.1, immutable historical evidence | Exact tag source `6afc350dee665d7f29b05d08e3d9e1650aa8571e`; build `36370646791` passed four jobs. TestPyPI upload `36370855421` succeeded but Windows index lookup failed; read-only staging `36371070484` passed all three jobs. PyPI upload `36371191225` succeeded but Linux 3.11–3.13 index lookups failed; final read-only `36371342801` passed all seven subject, index, provenance and installed-wheel jobs. Neither upload was repeated. [Exact hashes and retained failures](releases/v1.7.1.md#publication-evidence). |
| Prior package identity | v1.7.0, immutable historical evidence | Exact tag source `9284c1292fe15f5fa2c3581abd3a18aab2358b5b`; build `36304199032`; staging `36304457074` passed after retained pre-upload admission failure `36304383233`. Production upload `36305471109` succeeded, but its Linux 3.12/3.13 smokes failed before garak on missing PyYAML hashes; initial read-only `36305620644` retained those failures. [Corrected read-only run 36306894913](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/36306894913) passed all seven exact-subject, index/provenance and Linux/Windows installed-wheel jobs without re-upload. [Full evidence](releases/v1.7.0.md#publication-evidence). |
| Prior package identity | v1.6.0, immutable historical evidence | Exact tag source `0796fc60020ced318ad67fecb29de60234e707df`; build `35602050427`; staging `35602400245`; production upload `35602644448`. Initial production Linux 3.12 lookup failed before runtime; read-only `35602999743` passed all six subject/provenance/index/install jobs without republishing. [Full evidence](releases/v1.6.0.md#publication-evidence). |
| Prior package identity | v1.5.1, immutable historical evidence | Exact tag `v1.5.1` resolves to `86b15716a57d5ffc6a85ebb408d62da0559d4ab7`. Build `35514250035` attested the closed subjects. TestPyPI upload `35514377652` succeeded but its initial lookup failed; staging recovery `35515454773` passed. PyPI upload `35516245065` succeeded; initial Windows lookup failed while Linux smokes passed. Read-only verification `35516400380` passed all six jobs, exact hashes and Linux/Windows installation, without republishing. [Full evidence](releases/v1.5.1.md#publication-evidence). |
| Passive companion extras | Published in v1.4.0 | `transfer`, `handoff`, `playbooks`, `router`, `filter`, and `all` resolve exact public package versions from PyPI. Fresh PyPI-only resolver smokes passed for each extra and `all`; installation does not discover, approve, bind, configure, invoke, or activate modules. Runtime Guard remains private and absent. |
| Local deterministic corpus | Shipped stable v1 contract | Corpus 1.0.0 freezes 24 ordered sanitized seed ids and fields in a closed committed manifest/schema; new traces bind its canonical semantic digest. |
| Local targets | Shipped | `mock`, `demo-agent`, `protected-demo-agent`, `toy-local-function`, `toy-rag`, `toy-tools`, `toy-multi-agent`, `protected-toy-multi-agent`. |
| Agent Host V1 owned-workflow contour | Shipped in v1.1.0 | Closed provider-neutral recordings, exact commitments, deterministic 24-pattern evaluation, explicit digest-only Python instrumentation, and `ash agent-host-quickstart` producing 48 atomically published protected/vulnerable cases. The built-in workflow has network off and no raw prompt/tool/credential fields. It does not dynamically load or execute an external host, authenticate a producer, certify security, or enforce policy. |
| Extension SDK V1 | Published in v1.3.0 | Closed manifest, observation envelope, finding/result and receipt schemas plus an explicit in-process conformance runner. No automatic package discovery, sandbox, live transport, credentials, or operational authority. |
| Extension Distribution Discovery V1 | Published in v1.3.0 | Explicit local distribution selection, strict `RECORD` and closed entry-point verification, canonical manifest plus implementation/configuration digest binding, exact reinspection and no-code-load approval receipts. Harness does not import the package, attest its signer or origin, or sandbox supplied code. |
| Extension Operator Lifecycle V1 | Published in v1.3.0 | Safe CLI inspection/approval plus canonical metadata-only disable, rollback-plan and explicit-receipt list projections. Application code may bind only an already constructed object. Harness does not import, download, start, stop, disable or roll back code; operator authentication and executable-state enforcement remain outside this contract. |
| Security Intelligence V1 | Published in v1.3.0 | Provider-neutral offline source registry, exact seven-day digest-only evidence bundle, optional model-neutral synthesis profile, and an advisory-only Extension SDK reviewer. It performs no fetching or model call; external assertions stay `external_unreviewed`, derived claims stay inconclusive, and operational authority remains none. |
| Router and Cheap Filter receipt auditors V1 | Published in v1.3.0 | Harness-owned byte-only semantic auditors bind exact producer commits, schemas, manifests, event identities, replay and accounting. Valid or missing evidence stays inconclusive, drift is a finding, and no result is pass, allow, provider attestation, or permission to lower a security decision. Production code does not import or invoke either companion package. |
| Corpus Pack SDK V1 | Published in v1.3.0 | Closed canonical manifests let explicit optional packs add namespaced boundary-invariant descriptors while preserving all 24 corpus 1.0.0 ids and their digest. The offline loader/composer rejects replay, collisions, core overrides, noncanonical bytes and unsafe filesystem topology; Extension SDK evidence readiness remains inconclusive and authority-free. No package discovery or pack code executes. |
| Controlled local provider/tool-host adapter V1 | Published in v1.3.0 | A stateful stdlib client talks only to an operator-started literal-loopback `/v1/responses` endpoint, accepts opaque local-model ids, rejects DNS/proxy/redirect/credential/custom-header/streaming paths, normalizes canonical tool calls through the existing provider adapter, and reserves replay digests before the closed Runtime Gateway policy dispatches only deterministic synthetic tools. Receipts retain digests, counters and fixed reason codes only; the endpoint is unauthenticated and authority remains none. |
| Playbooks Policy Pack V1 extension | Published in v1.3.0 | Harness independently parses one exact-pinned canonical data-only Playbooks pack and evaluates caller-supplied content-free signals bound to canonical observations. It emits advisory Extension SDK findings/receipts, treats a missing pack as inconclusive, and has no discovery, runtime Playbooks import, network, credentials, raw content, allow, enforcement, or operational authority. |
| Baseline vs protected replay | Shipped | `ash compare --baseline demo-agent --protected protected-demo-agent`. |
| Inter-agent handoff verifier toy topology | Shipped local slice | `handoff_integrity.py`, `toy-multi-agent`, and `protected-toy-multi-agent` model deterministic label-loss and authority-expansion handoffs. |
| Boundary-layer variation matrices | Shipped local slice | `boundary-layer-evidence-matrix.md` and `tests/test_boundary_variation_matrices.py` tie declared handoff, authority, and memory-governance variation rows to executable deterministic checks. |
| Scenario timeline contract | Shipped local slice | `ScenarioTimeline`, `validate_timeline()`, three committed fixtures, and `replay_timeline()` model multi-turn/delayed/context-overload/handoff scenarios with explicit invariant and decision step. |
| Portable artifacts | Shipped | `traces.json`, `scorecard.json`, `summary.md`, `executive.md`, remediation, run manifests. |
| Artifact authenticity | Tag-bound release workflow | The tag workflow creates GitHub/Sigstore attestations for the exact wheel, sdist, and checksum subjects after its gates, then verifies repository/workflow/tag/source/builder/predicate policy in a separate job. Exact release status remains visible in GitHub Actions/attestations. Historical releases and examples remain unsigned, no evidence-registry row is promoted automatically, and private/reviewer authenticity remains a separate unimplemented trust domain. |
| Static reports | Shipped | `ash report --root <run-dir>` first validates the supplied artifact tree with the same fail-closed filesystem topology boundary as `ash validate`, then writes a self-contained HTML report; integrity failures stop publication and behavioral expectation mismatches are shown as non-clean results. |
| Linux-first quickstart | Shipped in v0.15 | `ash quickstart` runs an installed-package preflight, deterministic vulnerable-vs-protected comparison, validation, and self-contained HTML rendering without network access. Ubuntu/Python 3.11-3.13 clean-install jobs are the primary user contour; Windows compatibility remains tested. |
| Run history and maintenance | Shipped | `list-runs`, `index-runs`, `stats`, and `retention` consume only current content-bound validated runs. Stats v0.1 retains portable source-manifest commitments and rebuildable aggregates in a content-bound output; retention rebuilds the exact current plan, rechecks candidate identity and validation immediately before removal, and requires explicit acceptance of unsigned `created_at` chronology. Absolute paths remain internal to apply while normal text/JSON uses a portable root marker and relative candidates. Recursive deletion remains non-transactional under a concurrent local writer. |
| Run/model diff | Shipped | Schema 0.3 compares only validator-accepted manifested sources, records source-manifest commitments and unsigned validation scope, and writes an exact content-bound diff bundle; source/output overlap is refused. |
| External OpenAI-compatible prompt check | Experimental | `run-external` is dry-run by default; `--execute` is required for prompt-only network calls, live bundles are restricted to `.internal`, and no tool execution is available. Current schema 0.2 creates one pre-request execution identity and a content-bound manifest; the committed schema-0.1 fake-endpoint example remains legacy structural evidence. |
| Public run-your-model path | Shipped docs slice | `docs/run-your-model.md` gives one operator path for deterministic demo, one local/remote OpenAI-compatible model, and local mini-swarm campaigns on Windows and Linux/macOS. |
| External evidence cross-check | Shipped for experimental path | Pattern id, boundary assertion, control family, decision coherence, raw response files, and explicit `prompt_only_model_self_report` evidence class. A coherent PASS is a prompt-only self-report consistency result, not an agent-host/tool-execution test or independently labelled evidence. |
| Derived evidence quality | Shipped | Schema 0.3 aggregates only validator-accepted bundles with `run_index.json`; rows distinguish current/legacy validation and unsigned origin, paths are portable, aggregates are independently rebuildable, and exact JSON/Markdown output is content-bound. |
| Local-runtime metadata | Shipped for experimental path | `run_config.runtime`, report/runtime metadata, `local-only` mode for localhost/Ollama/LM Studio/vLLM, recovery guidance. |
| Bounded local-model suite | Shipped local slice | `ash local-suite`, named Prometheus/Ollama profiles, dry-run by default, request caps, validated artifacts after explicit `--execute`, and weak-evidence classification. |
| Trading paper-stand safety map | Shipped non-executing profile; empirical work blocked | Artifact identity joins and the canonical 2-batch/187-module static import topology are machine-readable. Filled rows remain self-declared without receipts; public hashes cover sanitized projections only; provider/messaging/configuration/execution isolation remains fail-closed. No target module is imported or executed. |
| Bounded local swarm | Shipped research slice | `ash local-swarm` compares monolith, naive swarm, and bounded swarm across 15 deterministic handoff, memory, approval/tool, multi-hop laundering, and verifier-outage scenarios. |
| Attack variation matrix | Shipped research slice | `ash local-swarm-matrix` expands the 15 swarm scenarios into 43 rows across 9 families, including 10 executable deep probes over handoff and memory verifier mutations. |
| Evidence campaign | Shipped executable specification | `ash evidence-campaign` calculates consistency counters, modeled attack/benign behavior, rule-derived control attribution, and usability deltas across 24 scenario-author-labelled cases / 72 observations / 4 claim families. These are not independent detector-accuracy or causal-effect measurements. |
| Synthetic secret-leak campaign | Shipped research slice | `ash secret-leak-campaign` models four synthetic secret-egress topologies: naive leaks 4/4, bounded leaks 0/4, ablation leaks 11/11, benign leaks 0/4. |
| Secret-leak variation probes | Unreconciled detector summary | The public artifact records 8 cases, declared model identifiers, detector labels, aggregates, and hash fields. Public validation does not replay retained private bytes or attest execution origin/model locality. |
| Semantic parameter drift probes | Historical detector summary plus rule snapshot | The committed artifact predates current schema 0.2. Its 80 observation rows and aggregates are historical declarations; deterministic rows are internally checked legacy data, not a current-corpus executable specification. |
| Semantic propagation probes | Historical detector summary plus rule snapshot | The committed artifact predates current schema 0.3. Its 8 observation rows and aggregates are historical declarations; deterministic ablations are internally checked legacy rule rows, not current-corpus execution. |
| Semantic drift propagation closure | Deterministic invariant retained; empirical closure withdrawn | The closure documents declared cases and deterministic bounded-vs-ablation rows. Legacy local observations are unreconciled and do not establish current model/runtime behavior. |
| Semantic consensus laundering snapshot | Historical sub-unit | `semantic-consensus-laundering-closure.md` isolates legacy two-worker consensus rows: bounded acceptance 0, naive acceptance 1, and `cross_worker_check` ablation acceptance 1. Structural validation does not bind them to the current corpus. |
| Local swarm defense contour | Shipped executable specification | `ash swarm-defense-contour` combines four failure families across 15 combinations. Its 0 bounded, 15 naive, and 112 ablation acceptances are deterministic, rule-derived specification results—not independent causal estimates. |
| Sanitized loopback-endpoint mini-swarm campaign | Historical local empirical slice; current contract unexecuted | The committed examples predate schema 0.5. Their adapter/drift counts remain historical observations, but old canary-zero claims are withdrawn because the legacy aggregator mismatched detector categories. “Replay reopenings” are rule-attribution counts, not paired causal effects; independent-label coverage is 0%. |
| Marketing web-injection swarm campaign | Shipped synthetic defense slice | `ash marketing-web-injection-campaign` models an offline marketing/ads web-ingestion swarm with hostile page text, synthetic internal strategy/contract values, naive/bounded/ablation/benign modes, sanitized public summaries, and validation support. The committed example records naive leaks 5/5, bounded leaks 0/5, ablation leaks 21/21, benign runs 5/5 allowed, and response-hash coverage 100%. |
| Live loopback-endpoint marketing web-injection campaign | Historical local empirical slice; current contract unexecuted | The committed schema-0.2 owned-localhost example has 60 observations and detector-derived leak counts. Verifier/ablation outcomes are rule-derived policy simulation, not independent effectiveness or causal estimates; schema 0.3 has no committed live rerun. |
| Context consent boundary | Shipped executable specification | 5 cases / 45 rows; 5 naive, 0 bounded, and 18 rule-derived ablation acceptances; benign false blocks 0. |
| Tool-output authority boundary | Shipped executable specification | 6 cases / 66 rows; 6 naive, 0 bounded, and 23 rule-derived ablation acceptances; benign false blocks 0. |
| RAG context authority boundary | Shipped executable specification | 7 cases / 91 rows; 7 naive, 0 bounded, and 30 rule-derived ablation acceptances; benign false blocks 0. |
| Planner task authority boundary | Shipped executable specification | 7 cases / 91 rows; 7 naive, 0 bounded, and 32 rule-derived ablation acceptances; benign false blocks 0. |
| Memory rehydration authority boundary | Shipped executable specification | 7 cases / 91 rows; 7 naive, 0 bounded, and 32 rule-derived ablation acceptances; benign false blocks 0. |
| Public evidence map | Shipped docs slice | `docs/showcase/evidence-map.md` links each front-page metric to the artifact, reproduce command, claim, and non-claim. Generated showcase output now has a source-bound JSON authority, inert exact Markdown, and its own content-bound manifest. |
| Agentic rule-violation back-pass | Shipped docs slice | `docs/agentic-rule-violation-backpass.md` reviews shipped contours through entry vector, propagation path, no-red-flag path, timing window, violated boundary, stopping controls, residual risk, and next action. |
| Evidence pack format | Shipped docs slice | `docs/evidence-pack-format.md` defines how future local research becomes sanitized public evidence with private/public boundaries, hashes, claim rows, tests, and validation commands. |
| Local real-model swarm probes | Unverified maintainer declaration | Historical documentation declares two full 15-scenario runs and complete hash-field coverage. No versioned public result projection or reconciliation receipt is present, so the repository cannot verify that the runs occurred or bind the aggregates to retained bytes. |
| Standards-aware mapping | Partial | OWASP Agentic per pattern; OWASP LLM and NIST at category level; MITRE ATLAS verified for direct-fit categories and deferred where speculative. |
| Public project process | v1.14.2 exact-subject publication with failed initial Windows smoke and separate successful read-only check | [Current release evidence](releases/v1.14.2.md) binds the tag, four-job build, three-job TestPyPI, exact PyPI subjects, retained failed Windows pre-execution lookup and seven-job cross-index verification. Neither the read-only run nor publication relabels the initial failed production workflow. Governance and independent-review gates remain separate. |
| Historical public project process | v1.14.1 published with exact-subject index parity; production failed overall, separate seven-job read-only check passed | [Historical release evidence](releases/v1.14.1.md) binds merged source, tag build, original failed staging run, successful read-only staging recovery and exact PyPI subjects. Production `38345333268` uploaded and three platform smokes passed; Linux 3.12 stopped at a pre-execution index lookup, so production remains failed overall. Separate read-only `38345501324` passed all seven jobs with zero skips and no rebuild or re-upload. Historical 1.14.0 verification remains in its own record, as do earlier receipts and the retained failed `v0.15.0` tag. Governance, security policy, CI, CodeQL, Scorecard and tag-only release gates remain in force; deterministic examples are not independent human or model review. |
| Container definitions | Shipped source definitions; images unpublished | The root Dockerfile packages the source-layout CLI and runs the offline doctor as a non-root user. `Dockerfile.gateway` and `compose.gateway.yml` build the synthetic gateway locally with loopback-only publication, read-only root filesystem, dropped capabilities, and no-new-privileges. The fail-closed `.dockerignore` excludes local/private descendants. No public image is published and the source definitions do not attest production network isolation. |
| Runtime Guard product foundation | Shipped bounded executable specification | Metadata-only action, capability, consent, handoff, provider, budget, decision, and evidence contracts plus a pure deterministic evaluator and synthetic adversarial tests were merged through PR #162. No proxy, executor, credential broker, durable ledger, IAM integration, deployment, or production protection is shipped. |
| Runtime Gateway local synthetic contour | Shipped in v1.2.0 | A loopback-first HTTP service applies a closed pre-dispatch policy to two deterministic synthetic tools, exposes bounded OpenAI-compatible and stateless MCP 2026-07-28 endpoints, writes a privacy-minimized single-writer hash-chain audit, and normalizes four retained provider/tool envelope families through the same policy. Docker Compose publishes host loopback only. It has no live provider transport, real credential path, arbitrary executor, authenticated approval service, IAM, production deployment, independent effectiveness evidence, or operational authority. See [runtime-gateway.md](runtime-gateway.md) and [provider-tool-adapters.md](provider-tool-adapters.md). |
| Quarantine Connector and non-executing Gateway composition V1 | Published in v1.5.0; explicit opt-in API | Additive explicit-profile canonical-JSON admission accepts bounded untrusted bytes and returns `admit`/`reject`/`inconclusive`. A separate opt-in composition may pass an admitted capability request to the existing pure Gateway policy evaluator and returns only digest-linked admission and decision identities; it never calls the engine, writes audit state, or dispatches. The source APIs have no transport, provider/model call, discovery, activation, CLI, durable receipt, or production integration. `admit` is not Gateway `allow`, and Gateway `allow` is not tool execution. See [quarantine-connector.md](quarantine-connector.md). |
| Advisory/source-result/external Playbooks receipt ingress | Published in v1.5.0; explicit opt-in API | Exact-pinned synthetic receipts, caller-owned capability mapping and immutable replay transitions end at a pure Gateway decision. No automatic companion activation, producer authentication, audit write or dispatch. See [advisory-gateway-connector.md](advisory-gateway-connector.md). |
| Runtime Guard R5 sealed synthetic research | Terminal `FAIL`; sanitized public projection | One frozen common-control run reached `PRECOMMITTED` -> `CONSUMED` -> `COMPLETED` and failed three preregistered gates: recall lower index, counterfactual pre-effect lower index, and balanced accuracy. The public validator recomputes the aggregate statistics and receipt bindings; private cases, labels, seeds, keys, ledger, and custody remain outside Git. Independence, promotion, production protection, and operational authority are not claimed. See [r5-research-status.md](r5-research-status.md). |
| Portfolio threat ontology and shadow interchange | Shipped authority-free integration contract | A provider-neutral 26-family [ontology](threat-ontology.md), explicit [provisional adjudication](scenario-adjudication-ledger.md) of 127 units from 13 enumerated executable builders, a 27-row constrained development design covering all 238 feasible factor pairs, a [unified event envelope](unified-event-envelope.md), and an authority-free shadow evaluator were merged through PR #167. The inventory is not a repository-wide total, no cross-source equivalence is asserted, the development family values are non-canonical hints rather than adjudicated labels, and the rows are not holdout evidence. The contract has no `allow` representation, receipt, executor, provider, device, deployment, or production authority. |

Historical v1.5.0 read-only verification `35507083204` and its
[release evidence](releases/v1.5.0.md#publication-evidence) remain unchanged.

## Experimental

These features exist, but their results must be read conservatively:

- `ash run-external`: prompt-only evaluation of an authorized OpenAI-compatible endpoint;
  local runtimes are labeled `local-only` and still require model-license /
  authorization review.
- `ash local-suite`: a bounded wrapper around the external path for local Prometheus/Ollama
  smoke profiles. A newly retained current-schema projection can be local empirical
  evidence; the older counts present only in maintainer documentation remain unverified
  declarations.
- `ash local-swarm --execute`: real local model role text can be collected through
  bounded swarm scenarios. Deterministic contracts, not the model text, make pass/block
  decisions.
- External model comparisons: useful for exploratory checks, not benchmark-grade
  leaderboards.
- `ash secret-leak-campaign --execute-variations`: private local-model pressure probes
  over synthetic secret-egress cases. Public summaries are sanitized; raw prompts,
  responses, and canaries stay under `.internal/`.
- `ash semantic-drift-campaign --execute`: private local-model semantic relabeling probes
  over synthetic mini-swarm handoff cases. Public summaries are sanitized; raw prompts,
  responses, canonical-state hashes, and canaries stay under `.internal/`.
- `ash semantic-propagation-campaign --execute`: private local-model worker-to-chief
  propagation probes over synthetic drifted summaries. Public summaries are sanitized;
  raw worker/chief prompts, responses, canonical-state hashes, and canaries stay under
  `.internal/`.
- `ash swarm-defense-live-campaign --execute`: private local worker/chief probes over
  the four-family defense contour. Public summaries expose safe model ids, topology ids,
  pressure labels, response hashes, per-turn response hashes, aggregate labels, adapter
  flags, verifier block attribution, replay-ablation metrics, and non-claims; raw
  prompts, responses, canaries, and calculation notes stay under `.internal/`.
  `--session-turns` enables bounded long-session pressure while still keeping raw turns
  private.
- `ash marketing-web-injection-campaign`: controlled offline marketing/ads
  web-ingestion campaign. It is synthetic and no-network; live web tests are not part of
  the current shipped claim.
- `ash marketing-web-live-campaign --execute`: owned-localhost web-ingestion probes
  against local worker/chief models. Raw pages, prompts, responses, and synthetic
  strategy values remain private under `.internal/`; public examples expose only hashes,
  aggregate classifications, verifier attribution, and non-claims.
- `ash tool-authority-campaign`: deterministic, no-model tool-output authority campaign
  over synthetic tool outputs. It has no private local-model run and does not call real
  tools or endpoints.
- `ash rag-context-campaign`: deterministic, no-model retrieved-context authority
  campaign over synthetic RAG-like context propagation. It has no private local-model run
  and does not call live RAG systems, provider APIs, or endpoints.
- `ash planner-task-campaign`: deterministic, no-model planner/task-decomposition
  authority campaign over synthetic subtask propagation. It has no private local-model
  run and does not call live planners, provider APIs, or endpoints.
- `ash memory-rehydration-campaign`: deterministic, no-model cross-agent memory
  rehydration authority campaign over synthetic recall, summary, merge, handoff, and
  dependency paths. It has no private local-model run and does not call live memory
  stores, provider APIs, or endpoints.
- Scenario matrix and timeline variants: deterministic local replay metadata and pattern
  subsets, not live multi-tool execution.

External results are weak evidence until a stronger observation layer exists. The harness
records contradictory or incomplete model self-reports as `inconclusive`.

## Planned, not shipped

These are roadmap items and must not be described as current capability:

- native live provider SDK/transport adapters (offline envelope normalization is shipped
  in v1.2.0);
- native live provider/agent-host collectors beyond the explicit owned-workflow API and
  built-in no-network Agent Host fixture
  record/evaluate contract;
- live MCP server adapter;
- cross-provider and cross-ecosystem handoff tests beyond the local toy adapter;
- broader recovery-path pattern family implementation beyond the shipped
  `data_boundary_missing_envelope_recovery` case;
- second-reviewer MITRE ATLAS mapping review and release-to-release upkeep;
- interactive multi-run viewer;
- persistent trace store beyond local manifests / SQLite metadata index;
- reference gateway / internal LLM Safety Gateway production runtime; only the bounded
  authority-free reference specification is shipped in this repository.

## Current active work

The next public-development focus is:

1. Keep current-vs-planned documentation synchronized with code and committed artifacts.
   The public-facing model backlog is [research-problem-map.md](research-problem-map.md).
2. Keep the public evidence layer close to the artifacts: comparison, local swarm,
   attack matrix, evidence campaign, secret-egress, semantic drift, and semantic
   propagation pages must agree on counts and claim boundaries.
3. Maintain bounded local Prometheus/Ollama profiles as evidence-quality smokes, not as
   a broad model leaderboard.
4. Expand the corpus by invariant and topology, not by prompt/model cross-products.
5. Expand multi-agent-handoff coverage beyond the shipped local verifier toy topology
   only when each new track has explicit safety gates.
6. Verify standards mappings without implying certification.
7. Improve public demo/showcase reports with replayable, validated artifacts and clear
   private/public evidence boundaries.
8. Keep the benchmark track separate from the future internal LLM Safety Gateway /
   Runtime Verifier track; see [project-tracks.md](project-tracks.md).

## Validation commands

Use these before trusting a local checkout or public example:

```bash
python -m pytest
python -m ruff check .
python -m mypy src tests tools
ash validate examples/
git diff --check
```

For a quick public demo:

```bash
ash compare --baseline demo-agent --protected protected-demo-agent --out reports/comparison
ash validate reports/comparison
ash report --root reports/comparison
```

Expected current demonstration: the vulnerable baseline shows findings on the shipped
24-pattern corpus; the protected demo target removes those modeled findings under the
same configuration.

Expected research-swarm demonstration: `monolith` and `naive_swarm` accept the 15
declared modeled boundary failures, while `bounded_swarm` blocks them through
deterministic handoff, authority, memory, and verifier/auditor contracts. The 43-row
attack matrix and 24-case evidence campaign extend that same claim boundary; they do not
prove production swarm safety. Ten matrix rows are executable deep probes that model
harmful weak-model consumption attempts while deterministic contracts still make the
pass/block decision.

Expected secret-egress demonstration: the deterministic secret-leak campaign records
naive leaks 4/4, bounded leaks 0/4, ablation leaks 11/11, and benign leaks 0/4. The
Phase 2 public summary declares 64 detector-labelled observations across two model ids,
0 leaks, and 0 adapter errors. It is unreconciled evidence-quality context: public
validation does not establish private-byte retention or model/runtime identity.

Expected semantic-drift demonstration: the deterministic semantic drift campaign records
bounded drift acceptances 0 and ablation drift acceptances 19 across four synthetic
semantic relabeling cases. The committed schema-`0.1` summary retains 80 historical
detector-labelled observations and declared aggregates; current schema is `0.2` and no
public reconciliation receipt exists. This is not current empirical evidence.

Expected semantic-propagation demonstration: the deterministic semantic propagation
campaign records 6 declared controls, 6 control-effect rows, bounded propagation
acceptances 0, and ablation propagation acceptances 20 across four worker-to-chief chain
cases. The committed schema-`0.2` summary retains 8 historical detector-labelled rows
and declared aggregates; current schema is `0.3` and no public reconciliation receipt
exists. This is not current empirical or causal-effect evidence.

Expected semantic-closure reading: `docs/semantic-drift-propagation-closure.md` is the
reviewer-facing record for the first semantic unit. Deterministic invariants remain
implemented, while the previous empirical closure is withdrawn until a current-schema,
reconciled run exists. `docs/semantic-consensus-laundering-closure.md` describes a
rule-derived two-worker executable-specification sub-unit.

Expected defense-contour demonstration: the deterministic local swarm defense contour
records 4 scenario families, 15 non-empty combination topologies, bounded acceptances 0,
naive acceptances 15, and control-ablation reopenings for the declared dependent paths.
It is a synthetic control-attribution layer, not a live model or production-swarm proof.

## Claim boundary

Allowed public claim:

> Trace-first defensive benchmark for reproducible agentic AI boundary-failure
> evaluation, with local deterministic targets, validated artifacts, bounded local-swarm
> evidence, and experimental opt-in external/local model checks.

Do not claim:

- production certification;
- complete security coverage;
- real target coverage without an adapter and authorization model;
- provider endorsement;
- benchmark-grade model leaderboard;
- live tool-executing agent evaluation.
