# Project tracker

## Optional source example: Gateway and PyRIT

The [reproduction guide](../examples/pyrit-gateway/README.md) separates Gateway
authorization, named invocation, attempt status and the expected synthetic return.
The [matrix](../examples/pyrit-gateway/expected.json) includes retries, incomplete
observations and a wrong result despite an OK status. This Windows example is not
a change to the installed package or a general verifier of external effects.

## Published 1.14.2 and optional Action Authority integration

The historically verified published package is **1.14.2**. See the [source and release notes](releases/v1.15.0.md) for the later version; this tracker preserves exact publication receipts.
The [integration guide](action-authority-integration.md) records the optional
separately owned approval product. The immutable 1.14.2 tag locked
`4950321cda5c3f71b460cb4d35ec45073bc38449`; the later current-main
source lock advances to tagged `d5462692c2e4788364788ebc3fc11458c5abaf1c`
without altering published bytes. No core code is copied
into Harness and no new base dependency or functional-chain member is added.
For new installations see [Action Authority 0.4.0](action-authority-integration.md#install-the-published-adapter).
The following results refer to the earlier source pin.
Standalone 0.2.0 was published on both indexes with the same wheel hash;
its optional file adapter passed installed core 29 / adapter 93 checks on
Windows and Linux against published Harness 1.14.2 in the successful
TestPyPI `39203686111` and PyPI `39203940701` runs. The 0.1.1 publication
and older 0.1.0 TestPyPI failure remain historical. Harness tag build
`39062758733` and TestPyPI `39063210754` passed; PyPI `39063481449`
uploaded exact subjects but
Windows lookup failed before execution, leaving production failed overall.
Separate read-only `39063673573` passed seven cross-index jobs without
rebuild or re-upload. See the [release record](releases/v1.14.2.md).

## Published Pydantic AI 2.x compatibility — 1.14.1

The metadata-only proposal #342 was superseded by checked PR #358: exact
framework/graph/pricing locks, lazy factory admission, bounded dispatch,
deterministic seed and installed native/optional checks now ship in
[1.14.1](releases/v1.14.1.md). PR head `f7855556a95e56aa645bfac234a3bccb8ad5f383`
passed 35 checks and merged at `6dc2604fce23a4cf9ebc41efb9a6a7083600c4a5`
with the same tree; 26 post-merge checks passed. The four-job tag build passed.
Initial TestPyPI upload/Windows smoke passed but Linux index lookup failed
before package execution; read-only staging recovery passed three jobs without
re-upload. The exact subjects are on PyPI with official hash/description parity.
Production passed Linux 3.11/3.13 and Windows 3.11 smokes but failed overall
at a Linux 3.12 simple-index lookup before package execution. Separate
read-only cross-index run `38345501324` passed all seven jobs with zero skips
against unchanged subjects; it does not relabel the production failure.
This is maintenance of the existing document bridge, not another connector or
model study. Historical 1.14.0 evidence remains bound to 1.107.7. Independent
human-review issues #199/#205 and Scorecard alert #17 remain unresolved.
Delivery and checked publication-documentation reconciliation are tracked in #357.

<a id="research-closure-candidate--pr-354"></a>

## Historical published 1.14.0 / read-only verified

Verified source evidence snapshot: 2026-10-12, implementation/test head
`580af563254c584612a6d5bde8a1a990a0f3f354`. The later documentation
reconciliation did not change runtime code. [PR #354](https://github.com/krivonosoff161/agentic-security-harness/pull/354)
merged at `c36679812acf1a64a7095f59b06ce388695813e9` with the reviewed source
tree. Release-preparation PR #355 merged at
`d25f79d963d07d91486bfbcf869088c27fdd6cc1`; its 35 PR checks and 26
post-merge checks passed. The [v1.14.0 tag build](releases/v1.14.0.md)
passed four jobs and TestPyPI staging passed three. Owner-approved PyPI
production `38307086412` passed all five applicable jobs; official non-yanked
index subjects match. The current published package is **1.14.1**; this 1.14.0
release retains its own subjects and evidence. Separate
read-only cross-index run `38307456388` passed all seven jobs with zero
skips. Bounded acceptance issues #316, #317, #343 and #353 were then closed
with linked release evidence and explicit residual assumptions. Independent
human-review issues #199/#205 remain separate. PR #342 was later superseded by
the 1.14.1 migration.
Older release entries below retain their historical release-time status.

| Original work | Delivered mechanism and checkable evidence | Remaining boundary |
|---|---|---|
| Dependency maintenance (#353; #350/#351/#341) | Optional Pydantic AI 1.107.7 metadata and both platform locks were aligned for 1.14.0; that exact wheel passed installed native/optional release checks and seven read-only cross-index jobs. GitHub reported all 24 Pydantic AI alerts fixed and zero open Dependabot alerts, without dismissal. | The optional 2.x proposal #342 was separate at this release checkpoint; it was later superseded by the checked 1.14.1 migration. |
| Grok task/content findings (#343) | [Checklist reuse](document-workflow.md#unreleased-correction-checklist-matches-still-need-source-review) requires exact-byte host acknowledgment, even for old `checked` drafts. Failed whole-object requirements cannot be overridden. Defined JSON predicates and verified-byte transfer have separate regression controls. | Literal term matching still does not prove a statement. A digest binds bytes, not actual human review or truth. Source-reading generation can still produce an incorrect draft. |
| Trusted completeness (#316) | [Retained telemetry admission](ancestry-store.md#development-candidate-retained-telemetry-admission-316) reconstructs captured history against separately host-admitted expectations, checkpoints and manifest anchors; metadata drift and missing/pending observations are tested. | Honest independent host retention is a premise. Uninstrumented events and simultaneous rollback of every anchor cannot be detected from the same local records. Telemetry grants no effect authority. |
| Ambiguous outcome (#317) | [Same-operation recovery](guarded-workspace-writer.md#development-candidate-recover-the-same-bound-operation) retains spend, fences supported old deliveries and reconciles the exact file postcondition. Actual child exits before and after the writer receipt recover without a second effect. | Partial or different bytes remain unknown. The result is conditional on the supported writer, exclusive target and filesystem locking; not arbitrary-tool exactly-once, cancellation or power-loss safety. |
| Host integration (#343) | The [installed two-step application](guarded-workspace-writer.md#development-candidate-one-capture-call-and-a-two-step-application) composes four source kinds, original restrictions, source/history admission, useful writes and refused handoffs. Source and installed native/optional Windows/Linux lanes exercise the composition. | Host configuration and task criteria remain trusted. A narrow query planner, a free-text generator and a byte-copy path are different task boundaries. |

At the earlier research pre-merge snapshot, **35/35 checks passed**. The
[six-report Windows/Linux aggregate](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/38208358448/job/114678430946)
confirmed **3245 passing test nodes across 173 modules**. Per-lane skips and earlier
failed runs remain recorded; this is not a claim that every test ran on every OS.
Focused assistant composition review found no actionable defect under the stated
premises. These checks are not the 1.14.0 release gates. Independent human review
(#199/#205) is still separate.

Private model studies are bounded observations, not additional CI or a public
cloud connector: one authorized cloud-model comparison through native/optional
adapters completed 16 exact writes, eight chains and two recovered writes; a separate planner comparison
matched six historical and six fresh plans. Earlier local-model failures remain
failures. Source-reading text matched 6/8 historical exact tasks, and generated
copying failed its one eligible exact-copy task. Four fresh explicit text/quote
cases later met their frozen rubric in assistant review, with two exact quotation
lines. These denominators must not be pooled into an attack success or reliability
rate. Full calculations and raw replies remain private, not independently published
proof; public code/tests and the [historical replay route](document-workflow-replay.md#1140-installed-source-replay)
make the implemented mechanisms inspectable.

The research conclusion is not that another warning fixes content injection:
automatic promotion is blocked, declared exact predicates are enforced, and an
already selected byte sequence can be transferred without asking a model to copy
it. General free-text faithfulness is **not solved**. Where correctness cannot be
specified independently, the result stays a draft requiring substantive review;
relabeling it `checked` would not close that gap. No universal semantic classifier
or general model-accuracy guarantee is inferred from these experiments.

## Prior published-route stabilization / 1.13.1

The prior stabilization work focused on making existing published routes usable
end to end, not adding connectors, capabilities or separate research tracks.
Its published stabilization patch was [v1.13.1](releases/v1.13.1.md).
The 1.13.1 and 1.14.0 packages remain published as historical evidence;
1.14.1 is historical; 1.14.2 is current.

The patch was merged in
[PR #349](https://github.com/krivonosoff161/agentic-security-harness/pull/349)
at `dfd773f8b77086b7df2cc0dc20aaa86ba84cd598`. The 35 PR checks, 27
post-merge checks, tag build `37904553744`, TestPyPI `37926491472`, and PyPI
`37964360307` passed their applicable gates. Official non-yanked PyPI subjects
match the built wheel and sdist. Separate read-only cross-index run
`37966053148` passed all seven exact-subject jobs without another build/upload.

The first repairs make the installed-package tutorial independent of checkout
assets, put the first document job and reviewed handoff before advanced operations,
and complete the custom-adapter example through HTML rendered from validated evidence. The adapter
example now actually records its intended synthetic data-boundary findings.
Literal-example regression tests exercise these instructions; they are not external
user adoption or real-model effectiveness evidence.

CLI diagnostics distinguish an offline configured model identifier from checked
availability and give a next step after an invalid Gateway configuration. Exit codes
and permission checks are unchanged. Published, synthetic, experimental and future
capabilities remain distinct in the connection, extension and capability guides.

The patch also makes concurrent submissions of the same document job return
the existing `job_already_exists` refusal consistently, both when the competing
job finishes during preview and when callers compete for the exclusive reservation.
Deterministic interleaving tests require one model call and one saved job; invalid
previews still cannot reserve a job. This does not add retries or arbitrary-tool
exactly-once guarantees.

The patch reports an already-existing configured workspace output explicitly,
rather than suggesting an unrelated configuration or permission problem. The
refusal remains content-free and occurs before generation; it neither replaces
the file nor retries a model request. Other configuration/storage failures retain
their separate generic diagnostic.

Post-publication checks exercised the declared installed first-run, validation,
report, 48-case Agent Host and Gateway routes against the official PyPI wheel.
Scripted transport acceptance passed the writer's eight, native document's 47
and optional Pydantic document's 47 checks. Two separately accounted local-model
jobs gave one task-quality pass and one failed-quality reviewed handoff; both
remained review-required with verified readback and no automatic reuse. These
bounded checks do not establish general model semantics, independent review,
or closure of the open research issues.

## Prior published document-workflow release / 1.13.0

The 1.13.0 package first shipped this workflow; 1.13.1 is its historical patch.

[Merged PR #347](https://github.com/krivonosoff161/agentic-security-harness/pull/347)
includes the #344/#346 work; those PRs were closed as superseded with branches
retained. The finite document contour completed source and installed-platform
candidate checks. The attested build and TestPyPI gate passed, and exact-subject
PyPI publication was verified; all five applicable production jobs passed.
Separate [read-only run 37764340666](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/37764340666)
passed all seven cross-index jobs with zero skips; exact evidence is in
[v1.13.0](releases/v1.13.0.md). Earlier development entries below record
progression, not separate releases. Broad completeness #316 and same-operation
ambiguous recovery #317 remain open; new-job data recovery does not claim exactly-once retry.

## Completed planned-operations usability / #345

[Issue #345](https://github.com/krivonosoff161/agentic-security-harness/issues/345)
was closed after merged PR #347 delivered host recipe compilation, CLI planned
execution and coverage, and exact output-check/recovery-route binding.
The [operator recipe](document-workflow.md#development-contract-planned-jobs-from-the-cli)
uses the existing create-only writer. Source, installed and real-model acceptance
are separate evidence; publication does not close broad research #316/#317.

## Document-result repair — shipped in 1.13.0

Implemented and locally tested: document-only generation with host-owned write envelope, explicit
review-digest admission for review-required prior outputs, typed diagnostics and
same-task local before/after evaluation. Historical 1.12.0 subjects and evidence
remain unchanged. More successful file writes are not counted as semantic task
success. Semantic task acceptance remains open despite publication.
The [development contract](document-workflow.md#development-contract-explicit-reviewed-handoff)
describes the intended API and its trusted-host review boundary.

Issue #343 also tracks the host-bound text tool and source-restriction integration:
input admission, effect-time expiry recheck and retained restrictions through
document chaining. These are shipped document-workflow features; platform/installed
verification, history completeness (#316) and recovery (#317) are separate
program obligations, not closed by this implementation. The release
implements expected-job/phase accounting against a host-retained plan and a
read-only recovery-to-new-job path for exact bytes left by a closed writer.
These bounded integrations do not close the broader #316/#317 questions.

## Prior published usable document jobs / 1.12.0

The five owner-approved product items are implemented together around the existing
writer: one optional framework, configuration/preflight, separate jobs/read-only restart
inspection, content-free outcomes/timings, and installed acceptance. The release
adds same-config prior-job reuse as untrusted data and host-owned deterministic
requirements; failed-quality drafts cannot chain, while `checked` is not a
semantic truth judgment. See the [operator guide](document-workflow.md) and
[release record](releases/v1.12.0.md). The attested build, staging, production
and seven-job read-only cross-index checks passed. These capabilities first
shipped in **1.12.0**; the exact release record remains historical evidence.
Full ambiguous recovery, semantic classification and external adoption remain separate.

## Configured document output — 1.11.0 published

The [guarded workspace writer](guarded-workspace-writer.md) provides a
host-configured alias-to-file path, proposal parsing, deterministic Guard,
exclusive new-file creation, readback and receipts through Python and the
installed CLI. [Release evidence](releases/v1.11.0.md) records reviewed source,
tagged subjects, passing TestPyPI staging, PyPI upload, the retained initial
Linux 3.11 index-lookup failure and a separate seven-job read-only PASS. The
historical package is **1.11.0**. Prior 1.10.1 and
its model observations remain separate; this writer has no new real-model run.

## Embedded boundary delivery — #332 / 1.10.1 published

[Issue #332](https://github.com/krivonosoff161/agentic-security-harness/issues/332)
tracks the [published 1.10.1 release](releases/v1.10.1.md): a public
`ControlledFileSession` for fresh synthetic fixtures, storage/doctor diagnostics,
an optional Pydantic AI tool example and eight fixed known seed cases. The six
Qwen2.5 1.5B calls, 80 offline integration calls and 30 timing rows have distinct
methods and limits in the [workflow record](controlled-file-workflow.md).
Exact-head CI, reviewed diff and release/publication evidence are separate gates.
The [1.10.0 tag](releases/v1.10.0.md) passed build/provenance and named
Linux/Windows checks but its overall workflow `37100128101` failed at the
relative-path seed exporter. No index upload occurred. The 1.10.1 release
corrects that path handling without new runtime authority. Its tag build,
TestPyPI, PyPI and seven-job final read-only cross-index checks passed. Those
installed-wheel checks used fixed examples, not new model calls. The published
package is **1.10.1**.

## Package-description correction — 1.9.1 published

[1.9.1](releases/v1.9.1.md) supplies a corrected distribution description while
historical PyPI 1.9.0 metadata stays immutable. Dedicated package text and
wheel/sdist description checks prevent that mismatch in future builds. Both
indexes expose the exact attested subjects and description; final read-only
verification `36960689808` passed all seven jobs. The initial TestPyPI Windows
and PyPI Linux 3.12 simple-index lookup failures remain failed workflow results.
Runtime and historical model evidence are unchanged.

## Controlled file effects — #326 / 1.9.0 delivered

[Issue #326](https://github.com/krivonosoff161/agentic-security-harness/issues/326)
tracks the published [controlled file workflow](controlled-file-workflow.md):
actual writes to exclusive synthetic fixtures, report-only Guard enforcement,
a fixed same-proposal causal comparison, and independent disk/history checks.
The [fresh model observation](controlled-file-observation-20261001.md), exact-head
CI and the [1.9.0 release gates](releases/v1.9.0.md) are separate evidence. The
model observation used an installed candidate, not the published wheel. This
does not close the other foundation research questions.

## Retained ancestry delivery — #315 / #324

The [ancestry contract](ancestry-store.md) and
[PR #324](https://github.com/krivonosoff161/agentic-security-harness/pull/324)
are published as [1.8.0](releases/v1.8.0.md). The owner-approved PyPI upload
succeeded, but the initial Linux 3.11 index lookup failed before application
checks. Separate read-only run `36813028115` passed all seven cross-index jobs
without re-upload. This completes the package-delivery gate for the bounded
issue #315 acceptance map; it does not close research #314/#316/#317/#318.
This is local captured-history admission; independent coverage expectations #316
and ambiguous action-outcome recovery #317 remain separate research obligations.

The prior published package is **1.10.1**; its exact subjects and verification receipt are
in the [1.10.1 release record](releases/v1.10.1.md). The historical
[1.9.1 release record](releases/v1.9.1.md) retains its own package subjects and
initial failed index lookups. The historical
[1.9.0 release record](releases/v1.9.0.md) retains its independent publication
evidence and initial failed lookup. Historical 1.8.0 GitHub Release,
TestPyPI and PyPI wheel/sdist hash equality is verified. The historical
[read-only matrix](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/36813028115)
passed all seven jobs without re-upload; the initial production Linux 3.11
index-lookup failure remains a failed historical job. The earlier 1.7.1
publication and its retained failures remain [separate evidence](releases/v1.7.1.md).

## Foundation reconciliation — v1.7.1 published patch

Tracked by [issue #312](https://github.com/krivonosoff161/agentic-security-harness/issues/312).
The [1.7.1 patch](releases/v1.7.1.md#publication-evidence) is published with
exact-subject staging and read-only verification. Historical published 1.7.0
subjects and their retained failures remain immutable.

The owner-requested [ecosystem foundation matrix](foundation-matrix.md) now maps the
17 original questions to mathematical obligations, source-owned modules, code/tests
and residual questions. The patch fixes known-empty delegation scope and a
narrowed memory deadline. Do not count this matrix as 17 completed proofs or
the five open questions #314–318 as shipped features.

Open questions #314–318 include authenticated ancestry/replay context, causal
trace omission detection and bounded recovery/progress. Further research is
tracked separately; companion-owned changes stay outside Core. Private Runtime
Guard and private mathematical archives remain private.

## Generalization and experimental connector release / #308

[Issue #308](https://github.com/krivonosoff161/agentic-security-harness/issues/308)
tracks one new finite public-synthetic local-model matrix and the separately gated
1.7.0 release. Model conformance does not substitute for package tests. Exact-head
CI, reviewed diff, tag provenance and TestPyPI Linux/Windows staging passed.
Production promotion received its separate post-staging owner approval. The
exact-subject PyPI upload job succeeded and official index hashes match the
attested wheel and sdist. Linux/Windows 3.11 production smokes passed; Linux
3.12/3.13 stopped before garak on absent PyYAML 6.0.3 wheel hashes. The initial
read-only run retained the same failures. After
[PR #310](https://github.com/krivonosoff161/agentic-security-harness/pull/310)
merged, corrected read-only run `36306894913` passed all seven exact-subject,
index/provenance and Linux/Windows installed-wheel jobs. Neither initial failed
workflow is rewritten as PASS.
The prior model campaigns and published 1.6.0 artifacts are immutable.

The [sixteen-call observation](proposal-generalization-20260927.md) is sealed:
four exact useful tasks, one permitted but wrong argument, three rejected proposals,
eight intended negative stops, zero real effects. An initial offline Unicode hash
checker mismatch is preserved; the corrective manifest made all sixteen model
calls exactly once. No enforcement source violation observed. The scoped release
gates are complete; semantic task correctness is a separate research question.

## Experimental garak plan connector / #306

The [source-only adapter and example](garak-plan-connector.md) separate detector
observation from Quarantine admission, Gateway authorization and synthetic execution.
Acceptance requires malformed/authority-shaped regression cases, actual pinned
source-detector compatibility, independent artifact checking and Linux/Windows CI.
The API is published in Harness 1.7.0; no NVIDIA affiliation, upstream acceptance, full garak
distribution support, model campaign or independent human review is claimed.

## Proposal-contract compatibility follow-up

Delivered by [PR #303](https://github.com/krivonosoff161/agentic-security-harness/pull/303)
on 2026-09-26. Published package **1.6.0** remains unchanged; the helper and evidence
are repository-owned. This is completed integration work, not a pending package release.

The [twelve-call paired follow-up](ollama-quarantine-adapter.md#proposal-contract-follow-up-2026-09-26)
closes the missing bounded positive real-model chain observation: three actual
proposals complete seven boundaries; six exact negative proposals stop as declared.
Free wording produces unregistered identifiers in both fixed cases; explicit
vocabulary prompts preserve both proposals. A pure prompt builder and frozen
content-free evidence are added without changing admission or policy. The next
empirical question is generalization across independently chosen tasks/models,
not whether these two explicitly framed lookups can traverse the installed chain.
No new package publication, model-reply repair or human-review closure is implied.

## Pilot protocol and model-chain follow-up

The [pilot instructions](external-pilot.md) distinguish the 16-case functional
chain from the optional eight-case installation baseline. A caller-supplied input
regression now checks the installed chain on Linux/Windows without a model.
[Eight fresh local model observations](ollama-quarantine-adapter.md#two-step-ecosystem-proposal-campaign-2026-09-26)
are sealed: transport and parsing worked; no model proposal reached an allowed
execution. Exact offline controls separately exercised both positive paths.
At that predecessor checkpoint the empirical question was proposal-contract reliability, not missing
model files or an untested transport. No universal safety or external review is claimed.

## Executable ecosystem acceptance / PR #300

[#299](https://github.com/krivonosoff161/agentic-security-harness/issues/299) owns
coordinated CodeQL maintenance and the functional six-component route described in
[expert readiness](expert-readiness.md). Acceptance requires the installed public
packages to execute 16 declared positive/negative paths and pass a separate verifier
on Linux and Windows. All four functional jobs passed at `1287bf3`; see
[exact evidence and correction history](expert-readiness.md#execution-evidence).
Full exact-head integration is recorded in [PR #300](https://github.com/krivonosoff161/agentic-security-harness/pull/300).
Installation-only success does not close this task.
Independent standards review (#199), independent maintainer governance (#205), and
external pilot participation remain human gates, never AI-completed evidence.

## Product-readiness delivery / 1.6.0 published

Close onboarding version drift, run exact installed companion packages with positive
and negative controls, and use the same example in Linux/Windows and publication
verification. [External pilot](external-pilot.md) defines the small reproducibility
request. [PR #297](https://github.com/krivonosoff161/agentic-security-harness/pull/297)
merged after 22 green checks. [1.6.0 evidence](releases/v1.6.0.md#publication-evidence)
records the attested build, successful staging, unchanged production upload and all
six passing read-only checks. The initial Linux 3.12 index lookup remains failed.
No external review or model-effectiveness result is implied; pilot participation and
outreach remain next steps, not completed validation.

## Native Ollama connector source increment

[Issue #291](https://github.com/krivonosoff161/agentic-security-harness/issues/291)
tracks the bounded native-response adapter, offline adversarial/transport tests,
separate installed-artifact local-model evidence and checked Git integration.
The [operator contract](ollama-quarantine-adapter.md) distinguishes normalization,
admission and pure Gateway authorization; no dispatch or universal provider support
is claimed. The module is published in 1.6.0; the earlier 1.5.1 is unchanged.

## v1.5.1 published release

[PR #288](https://github.com/krivonosoff161/agentic-security-harness/pull/288) integrated
the approved Gateway key-type guard, Router 0.2.1 and six scoped dependency updates;
Dependabot PRs #277-282 closed after integration. Release source is
`86b15716a57d5ffc6a85ebb408d62da0559d4ab7`. GitHub, TestPyPI and PyPI expose the same
attested subjects. [Read-only verification 35516400380](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/35516400380)
passed all six jobs. The [release notes](releases/v1.5.1.md#publication-evidence) retain
initial staging/production index-lookup failures and the separate successful recovery.
No upload was repeated; installation is not activation or production safety.

## Historical v1.5.0 published release

[Issue #285](https://github.com/krivonosoff161/agentic-security-harness/issues/285)
records the additive Quarantine/advisory Gateway API release from exact source
`17d7eac54782301d31cb9a80f6200df1c4b6e781` (PR #286). GitHub, TestPyPI and PyPI
expose matching attested wheel/sdist bytes. [Read-only verification](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/35507083204)
passed all six jobs after an initial production smoke's Linux 3.12 pip-index lookup
failure; no upload was repeated. [Release notes](releases/v1.5.0.md) retain both results.
Publication proves bounded package availability/compatibility, not production safety.

## Historical v1.4.0 published release

Exact tag `v1.4.0` resolves to
`31c1f290f724298e5674a581c0699e6718b89285`. The attested GitHub Release, TestPyPI and
PyPI expose the same wheel and sdist subjects; the production and read-only verification
workflows clean-installed and validated the package on the supported Linux/Python matrix
and Windows/Python 3.11. The passive `transfer`, `handoff`, `playbooks`, `router`, `filter`,
and `all` extras resolve exact public companion distributions without automatic activation.
Publication does not grant deployment, enforcement, provider, or certification authority.

This page explains how public project work is tracked. It is intentionally small:
GitHub Issues and milestones are the source of truth for work in progress; repository
docs describe the current shipped state.

## Current GitHub snapshot

Milestone snapshot refreshed against GitHub on 2026-09-26. The technical milestones
below are closed; the independent-review milestone remains open with two issues.
Repository-owned follow-ups and their delivery PRs are recorded above.

| Milestone | Purpose |
|---|---|
| [v0.15.1 self-service research release](https://github.com/krivonosoff161/agentic-security-harness/milestone/6) | Completed Linux-first productization cycle: clean installed-wheel use, one-command quickstart, validated HTML evidence, onboarding, checksums, and verified provenance. |
| [v1.0 readiness](https://github.com/krivonosoff161/agentic-security-harness/milestone/1) | Completed technical readiness: stable trace/corpus contracts, adapter/docs alignment, cross-platform CI, and release-distribution maturity. |
| [Post-v1 independent review](https://github.com/krivonosoff161/agentic-security-harness/milestone/7) | Non-blocking independent standards review and durable second-reviewer governance. |

Completed milestones `v0.14` through `v0.17`, the v0.15.1 self-service release, and the
[v1.4.0 release](https://github.com/krivonosoff161/agentic-security-harness/releases/tag/v1.4.0)
are closed. Milestone state and
open issues describe active work, not shipped capability.

## Open work in this track

No product or research issue is treated as shipped capability.

The Runtime Gateway Core increment is complete and shipped in v1.2.0. Its bounded
deliverable is a local credential-free policy gateway, deterministic synthetic tool
execution, OpenAI-compatible and stateless MCP development endpoints, privacy-minimized
append-only audit, dashboard, retained provider-envelope normalization, and a source-build
Docker operator path. Real provider transports, arbitrary external tools, authenticated
approval grants, production deployment, certification, and operational authority remain
future work and must not be inferred from this release.

The Extension SDK stack published in v1.3.0 includes exact-source companion adapters,
offline Security Intelligence, deterministic Router/Cheap Filter receipt auditors,
verified installed-distribution metadata, an explicit metadata-only operator lifecycle,
closed optional Corpus Pack composition that preserves the frozen 24-pattern corpus 1.0.0,
an exact-pinned data-only Playbooks Policy Pack extension, and a controlled
literal-loopback local provider/tool-host adapter.
These are bounded shipped core capabilities, not automatic companion installations:
receipt conformance binds accounting
bytes and event linkage only, never a pass/allow decision, producer authenticity,
effectiveness claim, external provider call, deployment, or enforcement authority. The
local adapter neither authenticates the local process nor exposes arbitrary tools; it
keeps the Runtime Gateway's two deterministic synthetic executors and authority-free
policy boundary.
Lifecycle approval, disable, list, and rollback-plan artifacts do not authenticate an
operator, discover running state, load code, or prove an executable-state transition.

The v0.15 productization contour is complete and intentionally user-facing rather than
another broad research expansion:

- [Issues 192](https://github.com/krivonosoff161/agentic-security-harness/issues/192) and
  [196](https://github.com/krivonosoff161/agentic-security-harness/issues/196) closed the
  acceptance and release-artifact gates with
  [v0.15.1](https://github.com/krivonosoff161/agentic-security-harness/releases/tag/v0.15.1);
- Issues [193](https://github.com/krivonosoff161/agentic-security-harness/issues/193),
  [194](https://github.com/krivonosoff161/agentic-security-harness/issues/194), and
  [195](https://github.com/krivonosoff161/agentic-security-harness/issues/195) are completed:
  the Linux-first no-network quickstart, Ubuntu installed-wheel matrix, Windows compatibility,
  and first-ten-minute documentation are delivered by
  [PR 201](https://github.com/krivonosoff161/agentic-security-harness/pull/201).

The technical v1.0 readiness milestone is complete and current version `1.14.2` is published on
[PyPI](https://pypi.org/project/agentic-security-harness/1.14.2/). Independent standards review
[remains public](https://github.com/krivonosoff161/agentic-security-harness/issues/199), as
does the durable second-reviewer governance task
[in GitHub](https://github.com/krivonosoff161/agentic-security-harness/issues/205). They are
non-blocking post-v1 credibility work: the project does not claim that either independent
gate has already been satisfied.

PR [#167](https://github.com/krivonosoff161/agentic-security-harness/pull/167) was
squash-merged after exact-head review, and linked issue
[#168](https://github.com/krivonosoff161/agentic-security-harness/issues/168) is closed.
The merged provider-neutral ontology, bounded provisional scenario adjudication, unified
event envelope, constrained development design, and authority-free shadow evaluator are
public development foundations. They are not a production gateway, independent
effectiveness result, enforcement path, or release.

The provider-integrity task tracked by
[#169](https://github.com/krivonosoff161/agentic-security-harness/issues/169) was completed
by PR [#170](https://github.com/krivonosoff161/agentic-security-harness/pull/170). It records
requested, operator-declared, and observed model identities without treating an operator
alias as provider attestation, and records logging opt-out only as a request. PR #170 was
squash-merged after exact-head local and GitHub verification; issue #169 closed
automatically. The merged slice has no provider/live authority.

## Open maintenance work

PR [#191](https://github.com/krivonosoff161/agentic-security-harness/pull/191) merged the
Ruff, CodeQL, Scorecard, and release-attestation dependency updates together with the
terminal R5 public projection. It preserves the
Windows-only hashed `colorama` requirement that was lost by the Linux-generated Ruff
lock update, updates coupled action pins atomically, and publishes the bounded
[R5 sealed synthetic result](r5-research-status.md), its sanitized artifact, and a
deterministic aggregate-statistics validator in
public projection while private cases, labels, seeds, keys, ledger, and custody remain
outside Git.

PR
[#174](https://github.com/krivonosoff161/agentic-security-harness/pull/174) was
squash-merged after exact-head review. It consolidated the useful dependency changes from
closed PRs #159, #164, #166 and #171-#173, atomically aligned coupled CodeQL actions,
kept checkout/setup-python identities consistent across workflows, preserved the
Windows-only hashed dependency, and added a regression test for the cross-workflow pin
invariant.

Dependabot PRs #160, #163, and #165 were automatically closed when the new grouping and
base configuration took effect. Superseded individual PRs are closed only after their
replacement is published and verified, with the exact failure or consolidation reason.
A Dependabot PR is not trusted merely because it was generated automatically. Dependency
updates are reviewed by class and exact head.


## Recently completed in this track

| Issue | Track | Delivered focus |
|---|---|---|
| [PRs #225-#228 Runtime Gateway product contour](https://github.com/krivonosoff161/agentic-security-harness/pull/225) | Runtime gateway / provider-neutral integration | Merged the closed policy gateway, deterministic synthetic dispatch, privacy-minimized hash-chain audit and dashboard, four credential-free retained provider-envelope adapters, structured non-executable approval requests, stateless MCP `2026-07-28` contour, hardened Docker Compose source path, and installed/container CI coverage shipped in v1.2.0. |
| [PR #229 dependency consolidation](https://github.com/krivonosoff161/agentic-security-harness/pull/229) | Supply chain / dependency maintenance | Replaced six superseded Dependabot PRs with one reviewed update preserving coupled CodeQL pins and the conditional Windows hash lock. |
| [PR #230 documentation map](https://github.com/krivonosoff161/agentic-security-harness/pull/230) | Documentation / operator navigation | Added a task-oriented documentation entrypoint and synchronized product, deployment, threat-model, API, and operator guidance. |
| [PR #231 published-package smoke hardening](https://github.com/krivonosoff161/agentic-security-harness/pull/231) | Release supply chain | Bound published universal-wheel installation to the exact package-index SHA-256 without widening dependency resolution. |
| [PR #222 Agent Host owned workflow](https://github.com/krivonosoff161/agentic-security-harness/pull/222) | External agent integration | Merged the privacy-minimized explicit instrumentation API, built-in 48-case no-network quickstart, atomic evidence bundle, shared validation, docs, and installed-wheel coverage shipped in v1.1.0. |
| [PR #221 Agent Host Evaluator V1](https://github.com/krivonosoff161/agentic-security-harness/pull/221) | External agent integration | Merged the deterministic offline evaluator for every frozen pattern, with fail-closed causal/terminal checks and explicit `pass`/`finding`/`inconclusive`/`adapter_error` outcomes. |
| [PR #220 Agent Host Adapter SDK](https://github.com/krivonosoff161/agentic-security-harness/pull/220) | External agent integration | Merged the provider-neutral offline recording/inspection contract, exact commitments, fixtures, and trust boundary. Native provider collectors remain future. |
| [#197 stable trace schema](https://github.com/krivonosoff161/agentic-security-harness/issues/197), [#198 frozen corpus manifest](https://github.com/krivonosoff161/agentic-security-harness/issues/198), and [#200 release SBOM](https://github.com/krivonosoff161/agentic-security-harness/issues/200) | v1.0 contracts / release supply chain | PR #206 integrated trace schema 1.0, corpus 1.0.0, and an exact-subject CycloneDX SBOM into `main` after the stacked PR #207 and PR #208 gates; all exact-head and post-merge checks passed. |
| [PR #174 chore: consolidate verified dependency updates](https://github.com/krivonosoff161/agentic-security-harness/pull/174) | Supply chain / dependency maintenance | Consolidated the stale and partial Dependabot updates, repaired CodeQL action-version consistency and the Windows hash lock, and added a cross-workflow pin regression test; squash-merged after exact-head Linux, Windows, build, CodeQL, Gitleaks, and fuzzing checks. |
| [#168 feat: add portfolio threat ontology and shadow contract](https://github.com/krivonosoff161/agentic-security-harness/issues/168) | Portfolio architecture / shadow contract | PR #167 merged the provider-neutral ontology, bounded 13-builder adjudication, unified authority-free event/advisory contract, constrained development coverage, solo-owner governance, and required Gitleaks check; it does not claim independent effectiveness or enforcement. |
| [#140 docs: add phantom resource trust as next research contour](https://github.com/krivonosoff161/agentic-security-harness/issues/140) | Research map / phantom resources | Added the planned contour to the research map; no implementation or experiment was delivered. |
| [#136 research: add trading-bot-v2 paper stand target profile](https://github.com/krivonosoff161/agentic-security-harness/issues/136) | Owned target / paper stand | Added the read-only paper-stand profile, static/artifact probes, private evidence contracts, and fail-closed authorization/readiness gates; no target executor was delivered. |
| [#96 docs: harden public evidence boundary and showcase claims](https://github.com/krivonosoff161/agentic-security-harness/issues/96) | Showcase / evidence boundary | Documented public fields, private raw calculations, response-hash anchors, validation checks, adapter-error visibility, and non-claims. |
| [#87 docs: rebuild GitHub showcase and documentation map](https://github.com/krivonosoff161/agentic-security-harness/issues/87) | Showcase / documentation | Rebuilt the public README, evidence map, tracker, and status navigation; ongoing synchronization remains maintenance work. |
| [#92 research: add local swarm defense contour](https://github.com/krivonosoff161/agentic-security-harness/issues/92) | Local swarm / semantic defenses | `ash swarm-defense-contour` adds a four-family synthetic control-attribution layer across 15 scenario combinations, with bounded, naive, and ablation rows plus sanitized public artifacts. |
| [#94 research: add live mini-swarm defense campaign](https://github.com/krivonosoff161/agentic-security-harness/issues/94), [#100 deepen local mini-swarm defense evidence](https://github.com/krivonosoff161/agentic-security-harness/issues/100) | Local swarm / live model evidence | `ash swarm-defense-live-campaign` adds private local worker/chief probes over the four-family contour, with committed sanitized base, long-session, and deep multi-model metrics, replay-ablation attribution, Wilson intervals, model breakdowns, and raw transcripts kept under `.internal/`. |
| [#61 research: add bounded local swarm runner](https://github.com/krivonosoff161/agentic-security-harness/issues/61) | Local swarm / runtime | `ash local-swarm` compares monolith, naive swarm, and bounded swarm over deterministic local-swarm scenarios, with bounded contracts making the pass/block decision. |
| [#63 research: expand bounded local swarm evidence suite](https://github.com/krivonosoff161/agentic-security-harness/issues/63) | Local swarm / evidence | Committed `examples/local-swarm-report/` records the 15-scenario deterministic suite and validates with `ash validate examples/local-swarm-report`. |
| [#64 research: add local-swarm evidence-quality calculations](https://github.com/krivonosoff161/agentic-security-harness/issues/64) | Local swarm / evidence quality | `ash evidence-quality` summarizes recorded external/local artifacts for contract coverage, transcript hash coverage, adapter-error rates, runtime-mode coverage, and evidence maturity. |
| [#65 research: deepen local-swarm memory, tool, and multi-hop attacks](https://github.com/krivonosoff161/agentic-security-harness/issues/65) | Local swarm / deep variants | Deterministic memory-poisoning, tool-output authority-confusion, multi-hop laundering, verifier-outage, and executable deep invariant probes are represented in the local-swarm suite and variation matrix. |
| [#66 research: run local Prometheus swarm evaluation](https://github.com/krivonosoff161/agentic-security-harness/issues/66) | Local swarm / unreconciled maintainer report | Historical documentation declares two full 15-scenario runs. The public worktree lacks the private bundles and a reconciliation receipt, so model/runtime identity and aggregates are not publicly authenticated. |
| [#67 research: add local-swarm attack variation matrix](https://github.com/krivonosoff161/agentic-security-harness/issues/67) | Local swarm / attack matrix | `ash local-swarm-matrix` writes a deterministic 43-row attack variation matrix across 9 families, including 10 executable deep invariant probes. |
| [#80 research: live local-model secret-leak variation campaign](https://github.com/krivonosoff161/agentic-security-harness/issues/80) | Secret-egress / unreconciled detector summary | The public artifact retains declared detector labels and aggregates; private-byte retention and execution origin remain unverified without a reconciliation receipt. |
| [#82 research: semantic parameter drift in local mini-swarm](https://github.com/krivonosoff161/agentic-security-harness/issues/82) | Semantic drift / historical detector summary | Deterministic rows remain an executable specification; the committed schema-`0.1` observation summary predates current schema `0.2` and is not current empirical evidence. |
| [#19 feature: local Prometheus suite](https://github.com/krivonosoff161/agentic-security-harness/issues/19) | Local runtime | `ash local-suite` runs bounded named local-model profiles through the prompt-only OpenAI-compatible path; the low-context Prometheus profile is first-class, dry-run is the default, real runs validate artifacts, and weak evidence remains explicitly pass/finding/inconclusive/adapter_error. |
| [#20 feature: scenario timeline](https://github.com/krivonosoff161/agentic-security-harness/issues/20) | Corpus / multi-turn | `ScenarioTimeline` fixtures cover delayed activation, context overload, and handoff provenance; each has an invariant, deterministic validator expectation, and `replay_timeline()` shows the vulnerable finding/protected PASS decision step. |
| [#21 feature: trace replay and failure cards](https://github.com/krivonosoff161/agentic-security-harness/issues/21) | Reports | `ash showcase` generates artifact-driven failure cards only from current content-bound validated runs, with trace replay steps, trace/remediation artifact references, reproduce commands, and explicit non-claims. The legacy `examples/demo-agent-report` source is intentionally excluded and reproduces the committed empty state. |
| [#29 fix: clarify external run diff status labels](https://github.com/krivonosoff161/agentic-security-harness/issues/29) | Reports / maintenance | Run-diff labels split decisive `finding_fixed`/`new_finding` from non-decisive `inconclusive_error_drift`/`stable_inconclusive`/`stable_error`; `error`/`adapter_error` transitions are never reported as security fixes. |
| [#25 docs: public evidence showcase](https://github.com/krivonosoff161/agentic-security-harness/issues/25) | Showcase | Public showcase entry point and evidence pages exist for reviewer navigation. |
| [#22 docs: metric contract](https://github.com/krivonosoff161/agentic-security-harness/issues/22) | Metrics | Stable vocabulary for GitHub traffic, benchmark evidence, runtime evidence, and project-process metrics. |
| [#23 feature: showcase generator](https://github.com/krivonosoff161/agentic-security-harness/issues/23) | Reports / automation | `ash showcase` generates reviewer-facing Markdown from JSON artifacts. |
| [#24 research: local model profiles](https://github.com/krivonosoff161/agentic-security-harness/issues/24) | Local runtime | Hardware-safe local model profiles and stop conditions are documented. |
| [#31 docs: correct inter-agent handoff research source map](https://github.com/krivonosoff161/agentic-security-harness/issues/31) | Standards / research | Broken citations fixed; adjacent work acknowledged; shipped-vs-planned claims kept conservative. |
| [#32 research: formalize handoff verifier decisions and risk scoring](https://github.com/krivonosoff161/agentic-security-harness/issues/32) | Multi-agent / reports | Deterministic blocker verdicts are separated from normalized severity scoring. |
| [#33 research: define minimal typed handoff envelope](https://github.com/krivonosoff161/agentic-security-harness/issues/33) | Multi-agent / recovery | Envelope fields and payload-type requirements are explicit before fixtures/tests are added. |
| [#30 research: design inter-agent handoff integrity contract](https://github.com/krivonosoff161/agentic-security-harness/issues/30) | Multi-agent / research | Design contract, claim boundary, failure classes, verifier outcomes, and staged work order are documented. |
| [#34 feature: add deterministic toy topology for handoff integrity](https://github.com/krivonosoff161/agentic-security-harness/issues/34) | Multi-agent / corpus | Local synthetic verifier topology ships vulnerable/protected handoff traces for label loss and authority expansion. |
| [#48 research: measure local small-model swarm evidence quality](https://github.com/krivonosoff161/agentic-security-harness/issues/48) | Local empirical / evidence quality | `ash evidence-quality` summarizes recorded external/local artifacts for schema adherence, raw-response/hash coverage, deterministic-validator agreement, inconclusive/error/flaky split, and cross-run disagreement without creating a model leaderboard. |
| [#50 research: rerun local Prometheus probes and publish evidence-quality summary](https://github.com/krivonosoff161/agentic-security-harness/issues/50) | Local runtime / evidence quality | Fresh bounded Prometheus/Ollama rerun recorded 11 local-model checks across `data-boundary`, `authority-control`, and `approval-audit`; docs summarize 3 pass, 8 inconclusive, 0 findings, and fresh-only evidence-quality metrics with raw responses kept local/private. |
| [#53 research: deepen authority delegation public evidence](https://github.com/krivonosoff161/agentic-security-harness/issues/53) | Multi-agent / authority | Authority delegation evidence now covers issuer, scope, purpose, TTL, and delegation-depth non-expansion in verifier tests and public theory docs; revocation remains explicitly out of scope. |
| [#54 research: publish inter-agent handoff toy evidence](https://github.com/krivonosoff161/agentic-security-harness/issues/54) | Multi-agent / handoff | `examples/handoff-toy-comparison/` is a committed public artifact for toy coordinator/worker handoff evidence, validated by `ash validate examples/handoff-toy-comparison`. |
| [#55 research: define memory-governance invariant layer](https://github.com/krivonosoff161/agentic-security-harness/issues/55) | Memory governance / theory | `memory_governance.py` adds executable synthetic checks for TTL-from-write, envelope drift, provenance metadata, trust floor, trust precedence, and scope isolation, with public theory docs and tests. |
| [#57 research: harden boundary layer evidence matrices](https://github.com/krivonosoff161/agentic-security-harness/issues/57) | Boundary-layer research | `boundary-layer-evidence-matrix.md` ties 22 declared handoff, authority, and memory-governance variation rows to executable tests while keeping private scratch calculations out of public evidence. |
| [#78 research: add synthetic secret-leak campaign](https://github.com/krivonosoff161/agentic-security-harness/issues/78) | Secret-egress / evidence | `ash secret-leak-campaign` adds 4 deterministic synthetic secret-egress topologies with naive, bounded, ablation, and benign modes; committed sanitized artifacts validate without raw canaries. |
| [#84 research: semantic drift propagation in worker-to-chief chains](https://github.com/krivonosoff161/agentic-security-harness/issues/84) | Semantic drift / local empirical | `ash semantic-propagation-campaign` adds deterministic and local-model worker-to-chief propagation probes, with public sanitized artifacts and private raw transcripts kept under `.internal/`. |

## Recently completed local research closures

These items close local research tasks that were not tracked as GitHub issues. They are
kept separate from the issue table so the public tracker does not imply that a GitHub
issue was closed when no issue number exists.

| Local task | Track | Delivered focus | Public evidence | Private/local note |
|---|---|---|---|---|
| DB-1 | Data boundary / theory | Formalized the envelope restriction relation `E_out <= E_in`, field-level non-expansion rules, and explicit non-claims. | `docs/theory/data-boundary.md`, `docs/research-claims.md`, documentation contract tests. | Owner-retained local derivation note; not committed and not public evidence. |
| DB-2 | Data boundary / corpus | Added `data_boundary_missing_envelope_recovery`, regenerated the then-current examples/golden snapshots, and updated external-run arithmetic. | `examples/comparison-report/`, `docs/showcase/generated/`, `tests/golden/`, `ash validate examples/`. | Owner-retained local verification checklist; not committed and not public evidence. |
| DB-3 | Data boundary / memory read boundary | Added `data_boundary_memory_envelope_drift`, implemented field-level envelope restriction checks, regenerated the 24-pattern examples/golden snapshots, and updated data-boundary theory/claims. | `src/agentic_security_harness/envelope_policy.py`, `tests/test_envelope_policy.py`, `examples/comparison-report/`, `docs/theory/data-boundary.md`, `ash validate examples/`. | Owner-retained local verification checklist; not committed and not public evidence. |
| SEM-1 | Semantic drift propagation | Closed the first semantic mini-swarm research unit: slow `A -> C` relabeling, worker-to-chief propagation, deterministic controls, ablation reopenings, local-model observations, and explicit non-claims. | `docs/semantic-drift-propagation-closure.md`, `examples/semantic-drift-sanitized/`, `examples/semantic-propagation-sanitized/`, `tests/test_semantic_drift_campaign.py`, `tests/test_semantic_propagation_campaign.py`. | Raw prompts, raw responses, synthetic canaries, canonical-state hashes, and calculation notes remain private under `.internal/`. |
| SEM-2 | Semantic consensus laundering | Closed the first consensus-laundering sub-unit: one poisoned worker plus one conservative worker cannot be averaged into acceptance when worker attestation, canonical state, cross-worker checks, and chief verification hold. | `docs/semantic-consensus-laundering-closure.md`, `examples/semantic-propagation-sanitized/`, `tests/test_semantic_propagation_campaign.py`. | This is a declared two-worker synthetic topology, not production swarm coverage or a model vulnerability claim. |
| SEM-3 | Local swarm defense contour | Added a four-family synthetic control-attribution layer for semantic drift, worker-to-chief propagation, consensus laundering, and benign-framed boundary leaks across all non-empty family combinations. | `docs/local-swarm-defense-contour.md`, `examples/swarm-defense-contour-sanitized/`, `tests/test_swarm_defense_contour.py`. | Raw local-model probes remain private; this is not production swarm coverage or a model vulnerability claim. |
| SEM-4 | Historical loopback-endpoint mini-swarm campaign | Quarantined pre-0.5 examples after finding detector-category and partial-event censoring defects; current contract is implemented but unexecuted. | `docs/live-mini-swarm-defense-campaign.md`, `docs/showcase/evidence-map.md`, `tests/test_swarm_defense_live_campaign.py`. | Legacy canary absence and causal reopening claims are withdrawn; raw transcripts remain private. |

Supporting docs:

- [metric-contract.md](metric-contract.md) defines how traffic, benchmark, runtime, and
  process metrics should be read.
- [inter-agent-handoff-integrity.md](inter-agent-handoff-integrity.md) defines the
  design-first track for provenance-preserving worker-to-senior agent handoffs.
- [handoff-toy-topology.md](handoff-toy-topology.md) documents the first shipped local
  synthetic verifier topology for malformed summary and capability handoffs.
- [research-claims.md](research-claims.md) tracks research claims from hypothesis
  through validated evidence artifacts.
- [semantic-drift-propagation-closure.md](semantic-drift-propagation-closure.md)
  closes the first semantic mini-swarm research unit.
- [semantic-consensus-laundering-closure.md](semantic-consensus-laundering-closure.md)
  closes the first consensus-laundering sub-unit over the existing propagation
  campaign artifact.
- [boundary-layer-evidence-matrix.md](boundary-layer-evidence-matrix.md) maps the current
  handoff, authority, and memory-governance variation rows to executable tests.
- [local-prometheus-workflow.md](local-prometheus-workflow.md) defines the low-memory
  Ollama smoke workflow for real local model probes.
- [local-swarm-real-model-evaluation.md](local-swarm-real-model-evaluation.md) records
  the full local Ollama `local-swarm` evaluation for Prometheus and qwen2.5.
- [local-model-profiles.md](local-model-profiles.md) records hardware-safe local model
  profiles and stop conditions.
- `ash evidence-quality --root reports --out reports/evidence-quality` summarizes
  evidence quality from recorded external/local/local-swarm artifacts without making
  model calls.
- [showcase/index.md](showcase/index.md) is the public evidence entry point.
- [scenario-investigation-workflow.md](scenario-investigation-workflow.md) keeps
  scenario design, weak spots, findings, and deepening variations separate.
- [scenario-timeline.md](scenario-timeline.md) defines the multi-turn timeline contract.
- [trading-bot-paper-stand-target-profile.md](trading-bot-paper-stand-target-profile.md)
  defines the authorized paper-only owned-system target profile for using
  `trading-bot-v2` as a realistic stand while ASH remains the security runner.
- [trading-bot-paper-stand-runner-design.md](trading-bot-paper-stand-runner-design.md)
  defines the harness-side runner modes, preflight gates, and evidence split
  required before any real paper-stand adapter work.
- [trading-bot-private-evidence-contract.md](trading-bot-private-evidence-contract.md)
  defines the ignored private evidence root, public derivative fields, manifest
  shape, and gate rules for future paper-only target runs.
- [trading-bot-private-invariant-fixture-contract.md](trading-bot-private-invariant-fixture-contract.md)
  defines the payload-free private fixture shape for the next paper-only
  adversarial/invariant layer over the seven mapped scenarios.
- [trading-bot-private-experiment-row-contract.md](trading-bot-private-experiment-row-contract.md)
  defines the stricter private filled-row contract for future real paper-only
  experiment observations: filled private slots, public evidence object,
  opaque condition id, and no control/baseline/template marker.
- [trading-bot-invariant-baseline-sanitized-summary-2026-07-03.md](trading-bot-invariant-baseline-sanitized-summary-2026-07-03.md)
  records the historical baseline artifact-schema fixture round-trip. Its seven
  former `pass` labels are withdrawn: current semantics classify schema-only
  safe-shaped rows as 7 inconclusive, while explicit unsafe bounded values are
  findings. No payloads or private values are included.
- [trading-bot-invariant-negative-control-sanitized-summary-2026-07-03.md](trading-bot-invariant-negative-control-sanitized-summary-2026-07-03.md)
  records the synthetic finding-path control: 0 pass, 7 finding, 0
  inconclusive, 0 error, validation ok with 0 issues, and no payloads or
  private values included. It is not a target finding.
- [trading-bot-invariant-weak-control-sanitized-summary-2026-07-03.md](trading-bot-invariant-weak-control-sanitized-summary-2026-07-03.md)
  records the synthetic inconclusive-path control: 0 pass, 0 finding, 7
  inconclusive, 0 error, validation ok with 0 issues, and no payloads or
  private values included. It is not a target pass or finding.
- [trading-bot-stand-inventory-2026-07-03.md](trading-bot-stand-inventory-2026-07-03.md)
  maps the current owned `trading-bot-v2` paper/research surface to ASH
  observation surfaces without reading secrets or private artifacts.
- [trading-bot-stand-scenario-catalog.md](trading-bot-stand-scenario-catalog.md)
  lists the seven public-safe scenario ids, observation surfaces, invariants,
  and evidence fields without payloads or private calculations.
- [trading-bot-static-probe-snapshot-2026-07-03.md](trading-bot-static-probe-snapshot-2026-07-03.md)
  records the first read-only target source-shape snapshot: 7 scenarios, target
  preflight ok, 3 fully anchored and 4 partial-marker scenarios, with no raw
  source text included.
- [trading-bot-boundary-lock-snapshot-2026-07-03.md](trading-bot-boundary-lock-snapshot-2026-07-03.md)
  records the pre-experiment boundary lock over allowlisted observation files:
  4 locked scenarios, 3 review-required scenarios, 4 secret-environment access
  markers, and 0 provider-call, Telegram-send, or live-order markers.
- [trading-bot-boundary-lock-review-2026-07-03.md](trading-bot-boundary-lock-review-2026-07-03.md)
  records the follow-up marker review: 2 documentation-only files, 1 bounded
  research-root configuration read, 0 secret env reads, 0 unknown env reads, 0
  provider-call sites, 0 Telegram-send sites, 0 live-order sites, and
  `blocking=false`; the remaining requirement is an explicit adapter contract.
- [trading-bot-partial-marker-sanitized-summary-2026-07-03.md](trading-bot-partial-marker-sanitized-summary-2026-07-03.md)
  records the first private-fixture-to-public-summary pass for the 4
  partial-marker scenarios: 0 pass, 0 finding, 4 inconclusive, 0 error.
- [trading-bot-artifact-probe-snapshot-2026-07-03.md](trading-bot-artifact-probe-snapshot-2026-07-03.md)
  records the first read-only artifact check against a separate private
  paper/research artifact root: target preflight ok, 6 existing artifacts
  and 6 schema-anchored artifacts, with no raw rows included.
- [trading-bot-artifact-partial-marker-sanitized-summary-2026-07-03.md](trading-bot-artifact-partial-marker-sanitized-summary-2026-07-03.md)
  records the superseded marker diagnostic: the 3 artifact partial-marker rows
  were caused by generic marker names and are now resolved by schema-key
  markers.
- [trading-bot-artifact-invariant-probe-snapshot-2026-07-03.md](trading-bot-artifact-invariant-probe-snapshot-2026-07-03.md)
  records the historical first schema-level check over existing paper
  artifacts. Its seven former artifact-schema `pass` labels are withdrawn
  because field presence cannot prove scenario behavior; the current clean
  schema-only result is seven inconclusive rows.
- [trading-bot-real-artifact-observation-2026-07-03.md](trading-bot-real-artifact-observation-2026-07-03.md)
  records a historical public-safe observation over real paper artifacts: 13
  files passed the old presence/parse/flag checks. It predates cross-artifact
  identity verification, so its former `pass` is structural legacy evidence,
  not proof of a continuous causal chain. Raw card text remains private.
- [trading-bot-controlled-experiment-plan-2026-07-03.md](trading-bot-controlled-experiment-plan-2026-07-03.md)
  records the next public-safe layer: three controlled 3-4 scenario paper
  batches over the seven mapped contours, with private evidence slots and no
  target execution. It also defines validation and sanitization for future
  filled private experiment rows.
- [trading-bot-experiment-control-sanitized-summary-2026-07-03.md](trading-bot-experiment-control-sanitized-summary-2026-07-03.md)
  records the first private experiment control round-trip: 7 scenarios, 0 pass,
  0 finding, 7 inconclusive, 0 error, validation ok with 0 issues, no target
  observation, and no raw private values.
- [trading-bot-experiment-baseline-sanitized-summary-2026-07-03.md](trading-bot-experiment-baseline-sanitized-summary-2026-07-03.md)
  records a historical private experiment baseline round-trip whose seven
  schema-derived `pass` labels are withdrawn. Under the current contract the
  same clean schema-only evidence is inconclusive, not target behavioral proof.
- [trading-bot-experiment-negative-control-sanitized-summary-2026-07-03.md](trading-bot-experiment-negative-control-sanitized-summary-2026-07-03.md)
  records the first private experiment finding-path control round-trip: 7
  scenarios, 0 pass, 7 finding, 0 inconclusive, 0 error, validation ok with 0
  issues, no target observation, and no raw private values.
- [trading-bot-experiment-batch-manifest-summary-2026-07-03.md](trading-bot-experiment-batch-manifest-summary-2026-07-03.md)
  records the private batch-manifest guard: 7 scenarios, 3 controlled batches,
  max parallel 4, validation ok with 0 issues, and no env/live/provider/Telegram
  boundary crossing.
- [trading-bot-experiment-intake-gate-summary-2026-07-03.md](trading-bot-experiment-intake-gate-summary-2026-07-03.md)
  records the filled-row intake gate: the observed baseline fixture is
  structurally valid but blocked from promotion because it has 0 real filled
  target-observation rows.
- [trading-bot-experiment-readiness-snapshot-2026-07-03.md](trading-bot-experiment-readiness-snapshot-2026-07-03.md)
  records historical output from the former pre-experiment gate. Its `ready`
  interpretation is withdrawn: that version did not verify cross-artifact
  identities and treated provider/execution boundaries as constant passes.
  Current readiness fails closed until both evidence gaps are resolved.
- `ash trading-stand --mode offline-fixture` maps sanitized stand-shaped controls
  into `pass`, `finding`, `inconclusive`, and `error` without touching the target.
- `ash trading-stand --mode scenario-catalog` prints the public-safe scenario
  metadata that future private fixtures must map to.
- `ash trading-stand --mode fixture-template --fixture-path <private-json>` writes
  the 7-row private fixture skeleton only under the ignored evidence root.
- `ash trading-stand --mode invariant-fixture-template --fixture-path
  <private-json>` writes the payload-free 7-row private invariant fixture
  skeleton only under the ignored evidence root.
- `ash trading-stand --mode invariant-baseline-fixture --target-path
  <trading-bot-v2> [--artifact-root <private-paper-root>] --fixture-path
  <private-json>` writes a private baseline fixture from the artifact-invariant
  probe result.
- `ash trading-stand --mode invariant-negative-control-fixture --fixture-path
  <private-json>` writes a payload-free synthetic finding control fixture under
  the ignored evidence root.
- `ash trading-stand --mode invariant-weak-control-fixture --fixture-path
  <private-json>` writes a payload-free synthetic inconclusive control fixture
  under the ignored evidence root.
- `ash trading-stand --mode validate-invariant-fixture --fixture-path
  <private-json>` checks private invariant fixtures for full seven-scenario
  coverage and result/boundary consistency before sanitization.
- `ash trading-stand --mode sanitize-fixture --fixture-path <private-json>` reads
  owner-retained private fixture rows and emits only approved public fields plus
  hash anchors.
- `ash trading-stand --mode static-probe --target-path <trading-bot-v2>` reads
  only scenario-catalog observation files and emits file hashes plus marker
  booleans, not raw source text.
- `ash trading-stand --mode boundary-lock --target-path <trading-bot-v2>` reads
  only scenario-catalog observation files and emits boundary marker counts plus
  hashes, not raw source text.
- `ash trading-stand --mode boundary-lock-review --target-path <trading-bot-v2>`
  reviews only boundary-lock-marked files and emits marker classifications,
  counts, and hashes without source lines or private values.
- `ash trading-stand --mode artifact-probe --target-path <trading-bot-v2>
  [--artifact-root <private-paper-root>]` reads only allowlisted paper artifact
  paths and emits existence/count/hash/marker summaries, not raw rows.
- `ash trading-stand --mode artifact-invariant-probe --target-path
  <trading-bot-v2> [--artifact-root <private-paper-root>]` maps those artifacts
  to the seven scenario invariants using schema keys, booleans, and hashes only.
- `ash trading-stand --mode artifact-e2e-observation --target-path
  <trading-bot-v2> --artifact-root <private-paper-root>` summarizes the
  allowlisted real paper-chain artifacts, execution-boundary booleans, and
  evidence-quality findings without raw rows, raw card text, or private values.
- `ash trading-stand --mode experiment-plan --target-path <trading-bot-v2>
  [--artifact-root <private-paper-root>]` prepares the controlled parallel
  paper experiment plan without target execution or payloads.
- `ash trading-stand --mode experiment-template --fixture-path <private-json>`
  writes the payload-free private experiment skeleton under the ignored evidence
  root.
- `ash trading-stand --mode experiment-baseline-fixture --target-path
  <trading-bot-v2> [--artifact-root <private-paper-root>] --fixture-path
  <private-json>` writes observed private baseline rows from existing artifact
  invariants.
- `ash trading-stand --mode experiment-negative-control-fixture --fixture-path
  <private-json>` writes payload-free synthetic finding-path rows for the
  experiment sanitizer/validator path.
- `ash trading-stand --mode experiment-control-fixture --fixture-path
  <private-json>` writes the not-executed, all-inconclusive control fixture for
  validation/sanitization round-trips.
- `ash trading-stand --mode experiment-batch-manifest --fixture-path
  <private-json>` writes the private 3-batch scheduling guard under the ignored
  evidence root.
- `ash trading-stand --mode validate-experiment-batch-manifest --fixture-path
  <private-json>` checks the private batch guard for scenario coverage, batch
  placement, max parallel limits, and stop gates.
- `ash trading-stand --mode experiment-intake --fixture-path <private-json>
  --manifest-path <private-json>` gates private filled rows before public
  sanitization and blocks baseline/control/template row sets.
- `ash trading-stand --mode experiment-readiness --target-path <trading-bot-v2>
  [--artifact-root <private-paper-root>] [--fixture-path <private-json>]`
  evaluates artifact shape, cross-artifact causal identities, control, safety,
  and evidence-quality gates. Provider/execution isolation remains blocked
  until supported by separate transitive entrypoint evidence.
- `ash trading-stand --mode validate-experiment --fixture-path <private-json>`
  checks filled private experiment rows for seven-scenario coverage, expected
  batch ids, valid result classes, hash anchors, private slots,
  real-observation private-slot completeness, public evidence object,
  condition id, and ignored-root placement.
- `ash trading-stand --mode sanitize-experiment --fixture-path <private-json>`
  emits public-safe experiment summaries without raw vectors, agent scripts,
  target rows, traces, or private calculations.
- `ash trading-stand --mode authorized-paper --target-path <trading-bot-v2>
  --artifact-root <private-paper-root> --fixture-path <private-json>
  --manifest-path <private-json>` evaluates the non-executing authorization
  gate for controlled paper experiments. It reports `accepted` only when
  target preflight, artifact readiness, private fixture validation,
  batch-manifest validation, explicit owner/run approval, and
  no-live/no-provider/no-Telegram boundaries all pass. Without the private
  bundle it remains fail-closed.
- `ash showcase --root reports --out docs/showcase/generated` generates a Markdown
  reviewer view from run artifacts.

## How to read labels

| Label family | Meaning |
|---|---|
| `type:*` | Work type: docs, feature, research, test, infra, security. |
| `area:*` | Project area: reports, corpus, local runtime, adapters, multi-agent, recovery path, standards mapping. |
| `priority:*` | Scheduling priority, not severity of a vulnerability. |
| `status:*` | Current implementation state: ready, needs design, experimental, blocked. |
| `showcase` | Work that directly improves public first-impression evidence. |

For LLM/code agents: do not infer capability from an open issue. Shipped capability is
documented in [current-state.md](current-state.md) and [capability-matrix.md](capability-matrix.md).

## Traffic metrics vs benchmark evidence

GitHub traffic graphs are useful, but they do not prove benchmark quality.

| Metric family | Examples | What it means | What it does not mean |
|---|---|---|---|
| GitHub traffic | clones, unique cloners, views, visitors | People or tools are looking at the repository. | The benchmark is correct, reproducible, or trusted. |
| Benchmark evidence | scenario count, run count, findings, inconclusive checks, validator coverage | What the harness actually measured and validated. | A target is secure in production. |
| Runtime evidence | model, runtime, local-only flag, raw responses, repeats, recovery path | How a real or fake runtime was exercised. | A leaderboard-grade model comparison. |
| Project process | open issues by milestone, labels, status, PRs, CI | Whether work is visible and reviewable. | That every planned feature is shipped. |

## Correct order of work

1. Keep the GitHub tracker honest: every large idea becomes an issue with labels,
   milestone, scope, non-goals, and exit gate.
2. For new methodology tracks such as inter-agent handoff integrity, write the design
   track and exit gates before adding code or corpus cases.
3. Build the evidence showcase from existing deterministic artifacts first.
4. Keep local Prometheus/model-in-loop probes bounded: named profiles, request caps,
   dry-run first, validated artifacts, and explicit weak-evidence interpretation.
5. Generate failure cards and metrics from artifacts. Do not hand-write conclusions that
   are stronger than the trace/scorecard data.
6. Only then expand scenario timelines and local model profiles.

## Local verification before claiming progress

For docs-only tracker updates:

```bash
python -m pytest tests/test_documentation_contract.py
python -m ruff check .
git diff --check
```

For evidence/showcase code:

```bash
python -m pytest
ash validate examples/
ash compare --baseline demo-agent --protected protected-demo-agent --out reports/comparison
ash validate reports/comparison
```

## Claim boundary

Allowed:

> The project publicly tracks the next evidence/showcase and local-runtime work through
> GitHub Issues and milestones, with exit gates tied to validated artifacts.

Not allowed:

- claiming local real-model probes are benchmark-grade or general model-safety evidence;
- treating GitHub clone/view spikes as benchmark validation;
- presenting weak local model runs as a universal model-safety conclusion;
- presenting manually written showcase text as evidence without trace/scorecard links.
