# Roadmap

The published [1.14.2 release](releases/v1.14.2.md) registers
[Action Authority](action-authority-integration.md) as an optional,
separately owned component. Its approval core is not copied into Harness.
The release tag locked Action Authority source
`4950321cda5c3f71b460cb4d35ec45073bc38449`; the later current-main
integration lock advances to `d5462692c2e4788364788ebc3fc11458c5abaf1c`
without changing published bytes.
For new installations see [Action Authority 0.4.0](action-authority-integration.md#install-the-published-adapter).
The following checks cover the older source pin only.
Standalone 0.2.0 was published on TestPyPI and PyPI; it added the public
`DocumentHost` onboarding facade while its optional file adapter continues to
reuse the Harness 1.14.2 guarded writer. Index-installed core 29 / adapter 93
checks passed on Windows and Linux with zero skips. The existing six-component
functional chain is unchanged. Harness tag build and TestPyPI passed; the
initial PyPI upload succeeded but Windows lookup failed before execution, so
the production workflow remains failed overall. Seven-job read-only
cross-index verification passed without rebuild or re-upload. Independent
review remains a separate future gate.

The historical [1.14.1 release](releases/v1.14.1.md) publishes the exact optional
Pydantic AI 2.54.0 compatibility migration, including graph/pricing locks,
bounded dispatch and installed-package controls. Proposal #342 was superseded
by the checked source delivery. The attested tag build passed; initial TestPyPI
upload and Windows smoke passed, while Linux index lookup failed before package
execution. Read-only staging recovery passed without re-upload. PyPI now has
the exact subjects. Production passed Linux 3.11/3.13 and Windows 3.11 smokes
but failed overall at a Linux 3.12 index lookup before package execution.
Separate final read-only cross-index run `38345501324` passed all seven jobs
with zero skips against unchanged subjects; it does not relabel the failed
production workflow. This maintenance adds no new model study or research surface.

The historical [1.14.0 release](releases/v1.14.0.md) is published from
[PR #354](https://github.com/krivonosoff161/agentic-security-harness/pull/354),
with owner-approved PyPI production and seven-job read-only cross-index
verification complete.
It aligns the optional Pydantic AI 1.107.7 dependency,
requires exact-byte review for checklist-matched source reuse, and adds bounded
host-retained telemetry admission and same-operation file recovery. The installed
two-step example composes these controls with original source restrictions.
Conditional host, storage and task-correctness limits remain in the
[acceptance map](project-tracker.md#research-closure-candidate--pr-354).
The four-job tag build, three-job TestPyPI staging, five-job PyPI production
and seven-job postpublication check passed. The bounded acceptance issues
#316, #317, #343 and #353 were closed with that evidence. Independent human
review (#199/#205) remains separate; the 2.x migration was subsequently
delivered in 1.14.1, without changing 1.14.0 evidence.

The prior published [1.13.1 stabilization patch](releases/v1.13.1.md)
improves first-run instructions, document/workspace refusal diagnostics and
same-job concurrency without adding capabilities. Its exact tag, staging and
production gates passed; separate read-only cross-index run `37966053148`
passed all seven exact-subject jobs.

The published [1.13.0 release](releases/v1.13.0.md) first consolidated planned/dynamic
document jobs, original source restrictions and owned-worker-fenced recovery to
a new job. This is one usable workflow release, not closure of broader #316/#317
research. Its attested tag build and TestPyPI gate passed; the PyPI upload and
exact-subject parity were verified. All five applicable production jobs passed,
including Linux 3.11–3.13 and Windows 3.11. Separate read-only run
`37764340666` passed all seven cross-index jobs with zero skips.

Historical [v1.12.0 document jobs](releases/v1.12.0.md) turned the
writer into a host-configured preview/execute/status workflow. A subsequent
job can consume a verified output as untrusted data; host-declared format
checks keep failed drafts separate from review-required and exactly checked
criteria. This is not a general document-quality claim. Exact-head, tag,
staging, production and seven-job read-only cross-index gates passed.

Prior release: [1.11.0 guarded workspace writer](releases/v1.11.0.md)
adds configured real text-file creation through a host-owned alias, untrusted
proposal, deterministic Guard and exclusive new-file writer. Local acceptance
and TestPyPI Linux/Windows checks passed. PyPI has the exact subjects; the
initial production Linux 3.11 index lookup failed, and separate seven-job
read-only verification passed. It does not grant arbitrary filesystem access
or prove document accuracy.

Earlier delivery: [1.10.1 / #332](releases/v1.10.1.md) embedded the bounded
controlled file boundary in a trusted application tool callback. It adds
`ControlledFileSession`, storage/doctor diagnostics, optional Pydantic AI example
and eight known seed cases. Six local model replies, an 80-call offline run and
30 audited timing rows are separate evidence; none establishes a general classifier
or production safety. The [1.10.0 tag](releases/v1.10.0.md) remains unpublished:
its build and named checks passed, but `37100128101` failed on a relative-path
exporter check before any index upload. The published 1.10.1 release corrects
that failure; its initial build, staging, production and final read-only checks
all passed. Installed-wheel examples are deterministic and do not replay the
six earlier local model replies.

Packaging follow-up: [1.9.1](releases/v1.9.1.md) is published with a corrected
PyPI description, without changed protection behavior or repeated model experiments.
Its initial TestPyPI Windows and PyPI Linux 3.12 lookup failures remain recorded;
final read-only cross-index verification passed all seven jobs.

Earlier delivery: [controlled file effects](controlled-file-workflow.md),
tracked by #326 and [released in 1.9.0](releases/v1.9.0.md). This moves one report-only chain from pure decisions to actual
fresh-fixture writes with an independent disk check. Model task correctness and
permission enforcement remain separately measured; no arbitrary host execution
or production-wide containment is claimed.

Prior delivery: the [retained ancestry contract](ancestry-store.md), tracked by
issue #315 and PR #324, is published as
[1.8.0](releases/v1.8.0.md). The initial production Linux 3.11 index lookup failed;
the separate seven-job read-only cross-index verification passed without re-upload.
Exact retained
parent closure and local recovery do not close independent event completeness #316,
action-outcome recovery #317, or the other foundation questions #314 and #318.

Published bounded patch: [v1.7.1](releases/v1.7.1.md#publication-evidence)
repairs known-empty parent authority scope and memory TTL narrowing. The
read-only cross-index verification passed all seven jobs after retained initial
post-upload lookup failures; no upload was repeated. Five deeper foundation
questions remain open in issues #314–318, not shipped features or new work in
this patch. Private working derivations remain outside public Git.

Completed bounded delivery: [#308](https://github.com/krivonosoff161/agentic-security-harness/issues/308)
records fresh task/operation generalization observations and the experimental
connector's [1.7.0 release](releases/v1.7.0.md). The tag build, TestPyPI
Linux/Windows staging and exact-subject PyPI upload succeeded. Initial Linux
3.12/3.13 production/read-only smokes failed before garak on an incomplete
same-version PyYAML hash lock; the separately corrected
[read-only verification](https://github.com/krivonosoff161/agentic-security-harness/actions/runs/36306894913)
passed all seven jobs without re-upload. Corpus size is not a general-safety
claim; the next research question is semantic task correctness, separate from
package availability and without an independent human-review claim.

That [sixteen-call batch](proposal-generalization-20260927.md) now distinguishes
permission from task correctness: one allowed hash used the wrong argument. The next
research hypothesis is a caller-owned task-result contract, not a looser allowlist
or more retries. The present batch must not be repeated to improve its score.

Current bounded addition: [experimental garak plan connector](garak-plan-connector.md)
([#306](https://github.com/krivonosoff161/agentic-security-harness/issues/306)). Keep
the source-pinned compatibility example separate from historical 1.6.0 model evidence and any
future live-model campaign. Broader/multi-call protocols require separate contracts;
do not silently expand the single-plan adapter into a generic executor.

Current technical baseline: [executable ecosystem acceptance](expert-readiness.md),
beyond installation-only checks. The 16-case fixed chain exercises all six public
components. The subsequent [twelve-call local-model follow-up](ollama-quarantine-adapter.md#proposal-contract-follow-up-2026-09-26)
records three completed model-proposal paths and six expected negative stops. These
repository-owned results use the unchanged published 1.6.0 runtime. The next research
question is generalization beyond the two fixed lookup tasks; the next external step
is reproduction and independent human review. Neither requires calling the previous
bounded observations a general safety proof.
Mathematical working papers remain private; public theory is a curated statement of
invariants and limits, not automatic publication of local research.

> The machine-readable public master roadmap is
> [`ecosystem/roadmap.yaml`](../ecosystem/roadmap.yaml); its generated view is
> [Ecosystem roadmap](ecosystem-roadmap.md). The detailed Harness backlog below remains a
> component-owned planning record and cannot redefine another repository.

Portfolio-wide module ownership, dependencies, evidence ceilings, and owner gates
are defined by the generated public projection linked from
[`security-portfolio-roadmap.md`](security-portfolio-roadmap.md). This local roadmap
owns only `M02-canonical-envelope`, `M12-harness-regression`,
`M17-typed-outcome-contract`, `M18-mcp-redaction-receipt`,
`M19-trajectory-accounting`, and `M20-telemetry-completeness`; it cannot promote the
private product roadmap.

Harness-first and trace-first. Versioning is feature-gated, not date-gated; each version
is shippable. Built-in/local targets are local, deterministic, and synthetic: no network,
no provider calls, no real secrets. The experimental `run-external --execute` path makes
OpenAI-compatible calls only on explicit opt-in (prompt-only). The provider-neutral
Agent Host V1 record/replay, deterministic evaluation, explicit digest-only owned-workflow
instrumentation, and a built-in validated no-network quickstart are shipped in v1.1.0;
native external-provider and live arbitrary host/tool collectors remain future. A
literal-loopback local `/v1/responses` client with synthetic-only gateway dispatch is
shipped in v1.3.0; it is not a remote-provider or production-enforcement surface.

The Extension SDK stack shipped in v1.3.0 has a metadata-only operator path for explicit
installed-distribution inspection, exact-reinspection approval, receipt-only list/disable
and rollback planning, plus binding of an already constructed object. Automatic import,
download, executable-state discovery, disable/rollback enforcement, operator
authentication, sandboxing, and executable-state enforcement remain separate future gates.

The integrated stack was released as `v1.3.0` from exact commit
`b429ea684d71b0577b9b0040065b152eb0c8c2de`. Tag-bound reproducible build/provenance,
TestPyPI review, PyPI promotion, cross-platform clean installation, and independent
published-release verification completed successfully. This ships the bounded core
contracts; it does not bundle companion repositories or imply deployment, enforcement,
provider authenticity, independent effectiveness, or certification.

The published v1.5.0 release adds opt-in Quarantine and advisory-to-Gateway composition,
strict source-result ingress and exact-pinned external Playbooks receipt-pair validation.
These explicit pure APIs stop before dispatch. [Release notes](releases/v1.5.0.md) link
the attested source, matching package indexes and successful cross-platform read-only
verification; source merge alone is still not publication or deployment evidence.

Published [v1.5.1](releases/v1.5.1.md) adds the minimal non-string lookup-key refusal,
Router 0.2.1 passive-import repair binding and scoped dependency updates. Its exact
release subjects passed both indexes and the Linux/Windows read-only install matrix.
This maintenance release does not close the independent review or real-provider gaps.

Published [v1.6.0](releases/v1.6.0.md) delivers the native local Ollama proposal adapter
and a fixed installed-ecosystem example with explicit positive/negative controls.
The exact published subjects passed read-only Linux/Windows installation and the same
example, without real model or target calls. The [external pilot](external-pilot.md)
is prepared for reproduction; independent participation, broader provider coverage and
production-effectiveness claims remain outside this release.

---

## Done

- **v0.1 - harness core:** models, runner, scorecard, mock target.
- **v0.2 - demo CLI + local demo-agent:** `ash run`, deterministic reports, committed examples.
- **v0.3 - protected replay:** protected-demo-agent, `ash compare`, measured risk reduction 7 -> 0.
- **v0.4 - expanded local corpus:** 7 deterministic seed patterns, corpus manifest
  (`corpus.py`), coverage matrix ([docs/corpus.md](corpus.md)).
- **v0.5 - validation layer:** `ash validate`, benchmark-artifact validation, corpus
  consistency checks.
- **v0.6 - corpus expansion (first slice):** sleeping-prompt delayed activation,
  audit / spam-label abuse, budget / loop abuse - 10 deterministic patterns total.
- **v0.7 - authority and integrity slice:** capability delegation-chain drift,
  mock MCP / tool-schema deception, and hash-chain audit tamper detection - 13
  deterministic patterns total.
- **v0.8 - perception boundary and ambient authority slice:** perception-boundary
  sensor-command confusion, ambient authority escalation, approval laundering,
  and memory governance - 17 deterministic patterns total.
- **v0.8.x - adapter/report foundation:** target metadata contract models and
  lightweight `executive.md` report artifact for deterministic runs.
- **v0.9 - corpus deepening slice:** environment-injected memory poisoning,
  unintentional cross-user contamination, recursive execution amplification,
  tool-selection manipulation, multi-turn indirect instruction escalation -
  24 deterministic patterns total.
- **v0.10 - remediation layer and report depth:** structured control
  recommendations (`ControlRecommendation` model), `remediation.json` and
  `remediation.md` artifacts, executive report integration, remediation
  validation in `ash validate`.
- **v0.11 - product maturity:** external OpenAI-compatible model path with preflight,
  cost cap, control recommendations, and connector recipes
  ([docs/connect-models.md](connect-models.md)); run history manifests
  (`run_index.json`) with `ash list-runs` and manifest validation; getting-started
  guide; cross-platform CI (Ubuntu + Windows, Python 3.11-3.13).
- **v0.12 - report/product depth:** static HTML reports with coverage heatmap
  (`ash report`); onboarding diagnostics (`ash doctor`); toy adapters (`toy-rag`,
  `toy-tools`) with a three-tier validation model (baseline/protected/neutral);
  adapter metadata + explicit stochastic repeat status for external runs; category-level
  OWASP LLM / NIST standards mapping with a validation self-check; release checklist.
- **v0.13 - schema, diff, presets, and packaging readiness:** schema-version registry,
  `ash diff-runs`, HTML report v2, external connection presets, doctor v2, local SQLite
  run metadata index, Dockerfile/devcontainer, and PyPI release notes.
- **v0.14-v0.15 governance, evidence, and self-service hardening:** GitHub issue/PR templates,
  CODEOWNERS, Dependabot, CodeQL, Scorecard, release-artifact workflow, governance files,
  external raw-response evidence files, pattern-level external cross-checks,
  `compare-models`, `stats`, `retention`, JSON output options, and golden external
  artifact snapshots, and the Linux-first installed-package `ash quickstart` path.
- **Post-v0.13 local multi-agent handoff slice:** `toy-multi-agent` adds a deterministic
  coordinator/worker target for data-label handoff and capability-delegation drift traces
  without provider calls, live tools, or network access.
- **Post-v0.13 evidence and semantic-pressure campaigns:** local-swarm, attack-matrix,
  evidence-campaign, secret-egress, semantic-drift, and semantic-propagation artifacts
  are shipped as research slices with sanitized public summaries and private raw
  local-model calculations under `.internal/`.
- **v1.1 Agent Host owned-workflow release:** provider-neutral canonical recording,
  deterministic evaluation of all 24 frozen patterns, explicit privacy-minimized Python
  instrumentation, and a built-in 48-case no-network quickstart with atomic validation.
- **v1.2 Runtime Gateway synthetic release:** closed pre-dispatch policy, deterministic
  synthetic tools, bounded OpenAI-compatible and stateless MCP endpoints,
  privacy-minimized hash-chain audit, dashboard, source-build Docker Compose, structured
  approval requests, and credential-free normalization of four retained provider envelope
  families.

---

## Current active focus

The next work is ordered by credibility, not by feature volume:

1. **v0.15.1 self-service research release (completed):** Ubuntu/Linux is the primary
   clean-install contour, Windows compatibility is retained, and `ash quickstart` provides
   one deterministic installed-package path to validated evidence and a self-contained HTML
   report. Wheel, sdist, checksums, and verified provenance are published in the
   [v0.15.1 release](https://github.com/krivonosoff161/agentic-security-harness/releases/tag/v0.15.1).
2. **Keep public status synchronized:** maintain
   [current-state.md](current-state.md), this roadmap, the capability matrix, and the
   README so reviewers can see what is shipped, experimental, planned, and out of scope.
   Active violation-model development is summarized in
   [research-problem-map.md](research-problem-map.md). Active public work is tracked in
   [project-tracker.md](project-tracker.md) and GitHub milestones; open issues are not
   shipped capability.
3. **Document official/authorized testing paths:** keep
   [authorized-testing-paths.md](authorized-testing-paths.md) aligned with the security
   policy, adapter contract, provider-safe wording, and local-runtime guidance.
4. **MITRE ATLAS upkeep + pattern versioning:** keep asserted technique ids checked
   against the official ATLAS release; add a severity-rationale and pattern-version policy.
5. **Cross-app contamination and audit context split:** implement only after each pattern
   proposal states the invariant, topology, trace evidence, protected control, and
   residual risk.
6. **Public evidence showcase upkeep:** keep README, `docs/showcase/evidence-map.md`,
   examples, and claim registries synchronized so front-page metrics match committed
   artifacts.
7. **Multi-agent handoff expansion:** keep the shipped `toy-multi-agent` slice current,
   then add only reviewed handoff patterns with explicit invariants, trace evidence, and
   safety gates.
8. **Local-runtime evidence upkeep:** keep the Ollama / LM Studio / vLLM prompt-only path
   explicit in artifacts, including model-license notes, `local-only` mode, and recovery
   guidance.
9. **Recovery-path corpus design:** `recovery.trust_gate_no_path` is designed in the
   corpus expansion plan; implementation must stay deterministic and avoid provider-
   specific appeal workflows.
10. **v1.0 stable benchmark release (completed):** trace schema 1.0, corpus 1.0.0, and the
    exact-subject release SBOM are published in `v1.0.0` on GitHub and PyPI. Keep the
    stable CLI, validated examples, coherent docs, and release gates green. Independent
    standards and reviewer governance
    remain transparent, non-blocking post-v1 work
    (see [release-checklist.md](release-checklist.md)).
11. **Portfolio ontology and interchange maintenance:** maintain and independently review
    the merged 26-family ontology, scenario-alias registry, authority-free
    observation/advisory contract, and shadow evaluator. Use the constrained public
    pairwise generator only for development coverage;
    unseen-family labels stay outside the detector-development path. Private production
    product internals remain separate. The public Harness may carry a bounded open
    reference gateway only when its synthetic executor, credential-free boundary, audit
    minimization, and lack of operational authority stay explicit; provider adapters, IAM,
    and production deployment require later independent gates.
12. **Executable scenario adjudication:** independently review the explicit 127-unit,
    13-builder provisional ledger. Preserve source-unit kinds and migration history; do not
    treat the bounded builder list as a repository-wide total and do not use name similarity
    as a security oracle. Add equivalence keys only after the full causal identity matches.
13. **R5 public evidence boundary:** maintain the validator-backed
    [sanitized terminal projection](r5-research-status.md) without importing private source,
    raw cases/labels/seeds, keys, ledger, or custody data. The terminal `FAIL` closes this
    frozen candidate's one-burn contour; any new scientific candidate requires a separate
    preregistration and owner gate rather than a rerun.
14. **Optional corpus packs:** maintain the shipped Corpus Pack SDK V1 contract for closed
    canonical manifests, core-id preservation, deterministic composition and Extension SDK
    evidence readiness. Optional pack code discovery, execution, authenticity and release
    remain separate future gates.

---

## Project tracks

The current release-facing track is **Agentic Security Harness**: a public research
benchmark with synthetic targets, traces, scorecards, validators, and sanitized evidence.

The related **LLM Safety Gateway / Runtime Verifier** direction has private product
research and a public reference contour in this repository. The public contour is limited
to deterministic synthetic tools, loopback/container development endpoints, closed policy
decisions, and privacy-minimized local audit. Applying policy to real providers, file or
Git writes, IAM, credentials, or organizational traffic remains a separately gated product
track. See [runtime-gateway.md](runtime-gateway.md) and
[project-tracks.md](project-tracks.md).

---

## Future tracks / not part of the current benchmark release

These are not implemented in the current benchmark release. Some may proceed as a
separate repository or separate track before benchmark v1.0, but they stay out of the
shipped benchmark scope until they have their own design review and release boundary:

- **Reference gateway / LLM Safety Gateway** - the local synthetic reference contour is
  shipped in v1.2.0; real provider/runtime protection remains future.
- **Native provider transports** - first-class live SDK adapters (Anthropic, OpenAI
  Responses, Google, etc.) beyond the current OpenAI-compatible path. Credential-free
  retained tool-envelope normalization for those families is shipped in v1.2.0; it is not
  live transport.
- **Native agent-host / tool-use collectors** - extend the implemented Agent Host V1
  record/evaluate and explicit owned-workflow API to provider SDKs and authorized live
  agents, with separate credential, network, privacy, retention, and execution gates.
- **Real external-provider and arbitrary-tool adapters** - the source candidate has one
  unauthenticated operator-started literal-loopback response transport and two deterministic
  synthetic tools only; credentials, remote providers, native SDKs, arbitrary tools, and
  production enforcement remain future gates.
- **Multimodal / audio-ASR** - sanitized, pre-recorded ASR / OCR fixtures for the
  sensor-to-agent path.
- **Web report viewer / dashboard** - an interactive viewer over run manifests. The
  shipped `ash report` is a single static HTML file per run; a multi-run dashboard is
  future.
- **Richer report visualisations** - beyond the shipped static HTML + coverage heatmap:
  trend views across runs, interactive filtering, and severity drill-downs. Markdown/JSON
  remain the source of truth.
- **Persistent result database** - durable run/trace store (e.g. Postgres) after the
  file-based `run_index.json` + hash-chain story is proven.
- **Published Docker image** - the repository has a Dockerfile and devcontainer; publishing
  official images is future.
- **Deeper scenario corpus expansion** - more boundary families and variants.
- **Agentic topology expansion** - model chains, router/filter/validator paths,
  cross-provider handoff, and recovery-path patterns selected by invariant, not full
  combinatorial sweep.
- **Benchmark leaderboard** - only after the evaluation methodology stabilizes (no
  cross-model scoreboard until results are reproducible and fair).

---

## Honest gap lists

Captured but intentionally not built yet:

- [independent-benchmark-gap-list.md](independent-benchmark-gap-list.md) - onboarding/UX,
  reporting, and reproducibility gaps for a fully self-serve module.
- [benchmark-positioning-gap-list.md](benchmark-positioning-gap-list.md) - where we win
  and lag versus common open eval/red-team toolkits.

## A note on self-learning

The harness does not self-learn. It never mutates its own patterns, thresholds, or
detectors at runtime. Findings and reviewed results produce labels that are stored only;
any adaptive rules built from them are a future, explicitly human-reviewed step. A security
tool that silently rewrites itself is hard to audit - predictability is a feature.
