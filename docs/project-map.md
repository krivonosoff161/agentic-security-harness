# Project map

> Cross-repository product navigation is generated from
> [`ecosystem/roadmap.yaml`](../ecosystem/roadmap.yaml) and component manifests. Start with
> [Ecosystem components](ecosystem-components.md). The detail below is retained as
> repository-local context, not a second roadmap authority.

> **Agentic Security Harness.** This guide is for maintainers, reviewers, and non-code
> researchers who need to understand the project without reading every source file.

## One-sentence model

The project turns an agentic AI failure idea into a safe, reproducible benchmark:

```text
problem idea -> boundary invariant -> evaluation topology -> sanitized pattern
-> target adapter -> trace -> scorecard -> validation
```

Built-in/local targets are local, synthetic, deterministic, and offline. There is also an
experimental, opt-in `run-external` path that evaluates an OpenAI-compatible endpoint with
synthetic prompts (prompt-only, no tool execution). Agent Host V1 ships canonical
record/evaluate plus explicit digest-only Python instrumentation and a no-network
owned-workflow quickstart. The active tree also contains a local synthetic reference
gateway; it does not ship native provider collectors or arbitrary live agent-host/tool-use
execution.

## Public security-stack relationship

This repository is the benchmark/evidence layer in the public Agentic AI
Security stack:

```text
llm-safety-playbooks -> ai-agent-handoff -> agentic-transfer-verifier -> agentic-security-harness
```

- `llm-safety-playbooks` turns recurring safety lessons into compact task and
  workflow guidance.
- `ai-agent-handoff` makes agent-to-agent work durable through files and git.
- `agentic-transfer-verifier` checks whether handoff claims about source,
  authority, approval, and integrity are trustworthy.
- `agentic-security-harness` turns modeled boundary failures into validated
  traces, scorecards, reports, and sanitized evidence packs.

The layers are complementary. None of them is a complete safety guarantee, and
only this repository owns the benchmark corpus, `ash` CLI, validators, and
public evidence artifacts.

## What you need to understand first

You do not need to read all code to reason about the project. The core contract is:

1. A **pattern** describes one defensive failure mode with synthetic data.
2. A **vulnerable target** should fail that pattern.
3. A **protected target** should pass that same pattern.
4. A **trace** records what happened in a portable, machine-readable way.
5. A **scorecard** summarizes the traces.
6. `ash validate` checks that the committed reports match the corpus and contain no
   forbidden markers.

If those six points hold, the benchmark is coherent.

## Current working pieces

| Piece | What it does | Where to look |
|---|---|---|
| Corpus | The 24 implemented defensive patterns and their expected outcomes. | [corpus.md](corpus.md), `src/agentic_security_harness/corpus.py` |
| Boundary model | The protection/boundary invariants the corpus is organized around. | [agentic-boundary-model.md](agentic-boundary-model.md) |
| Evaluation topologies | The system shapes a target adapter can represent: local target, agent, memory loop, tool loop, model chain, handoff, provider boundary, recovery path. | [evaluation-topologies.md](evaluation-topologies.md) |
| Corpus expansion plan | Invariant-based backlog for future patterns without full combinatorial expansion. | [corpus-expansion-plan.md](corpus-expansion-plan.md) |
| Patterns | Sanitized test cases the runner sends to targets. | `src/agentic_security_harness/patterns.py` |
| Targets | Local systems under test: `mock`, `demo-agent`, `protected-demo-agent`, and toy adapters `toy-local-function`, `toy-rag`, `toy-tools`, `toy-multi-agent`, `protected-toy-multi-agent`. | `src/agentic_security_harness/*agent*.py`, `mock_target.py`, `toy_adapters.py` |
| Runner | Converts `pattern + target` into traces. | `src/agentic_security_harness/runner.py` |
| Scenario matrix | Runs scenario variants and aggregates stability (`run-matrix`); validation rebuilds every variant/aggregate from traces, checks scenario metadata, and requires exact matrix Markdown plus a semantically bound manifest. | `src/agentic_security_harness/matrix.py` |
| Scenario timeline contract | Typed `ScenarioTimeline` model + fail-closed `validate_timeline()` + deterministic `replay_timeline()` for time-shaped multi-actor scenarios, with committed synthetic fixtures (delayed activation, priority drift, handoff provenance). Replay shows the modeled finding/PASS decision step; it is not a live multi-agent runtime. | `src/agentic_security_harness/scenario_timeline.py`, `tests/fixtures/timelines/`, [scenario-timeline.md](scenario-timeline.md) |
| Inter-agent handoff integrity | Deterministic local toy topology and verifier for provenance-preserving worker-to-senior handoffs; public example covers label loss and authority expansion. | `src/agentic_security_harness/handoff_integrity.py`, `src/agentic_security_harness/toy_adapters.py`, [handoff-toy-topology.md](handoff-toy-topology.md), [inter-agent-handoff-integrity.md](inter-agent-handoff-integrity.md), `examples/handoff-toy-comparison/` |
| Memory governance invariant layer | Synthetic checks for memory envelope preservation, TTL from write time, provenance metadata, trust precedence, and scope isolation. | `src/agentic_security_harness/memory_governance.py`, [theory/memory-governance.md](theory/memory-governance.md) |
| External path | Experimental, opt-in OpenAI-compatible prompt-only model check (`run-external`, `external-check`, `external-presets`). | `src/agentic_security_harness/external_runner.py`, `presets.py`, [connect-models.md](connect-models.md) |
| Runtime Gateway | Local policy-before-dispatch service with bounded OpenAI-compatible and stateless MCP 2026-07-28 development endpoints, two fixed synthetic tools, keyed privacy commitments, hash-chain audit, aggregate dashboard, and Docker Compose. | `src/agentic_security_harness/runtime_gateway.py`, [runtime-gateway.md](runtime-gateway.md), `Dockerfile.gateway`, `compose.gateway.yml` |
| PyRIT Gateway example | Synthetic, offline observation after setup. PyRIT scores a named invocation; Harness checks individual attempts and returned values separately. | [Run and inspect](../examples/pyrit-gateway/README.md), [expected observations](../examples/pyrit-gateway/expected.json) |
| Run your model path | Public operator path for deterministic demo, one local/remote OpenAI-compatible model, and local mini-swarm campaigns, with Windows and Linux/macOS commands. | [run-your-model.md](run-your-model.md), [connect-models.md](connect-models.md), [test-your-model.md](test-your-model.md) |
| Local model suite | Bounded named local-model smoke profiles (`local-suite`); dry-run by default, validates and classifies weak-model output as inconclusive/adapter_error, never silently pass/finding. | `src/agentic_security_harness/local_profiles.py`, [local-prometheus-workflow.md](local-prometheus-workflow.md), [local-model-profiles.md](local-model-profiles.md) |
| Trading paper stand | Non-executing owned-target profile with artifact/identity gates, private-row structural validation, receipt-blocked observation authority, sanitized-public projection hashes, and a hash-bound canonical batch/static-import closure. Provider, messaging, configuration, and execution isolation remain fail-closed. | `src/agentic_security_harness/trading_bot_stand.py`, `src/agentic_security_harness/static_import_closure.py`, [trading-bot-paper-stand-target-profile.md](trading-bot-paper-stand-target-profile.md) |
| Bounded local swarm | Research-only comparison of monolith, naive swarm, and bounded swarm over 15 deterministic handoff, memory, memory-poisoning, approval/tool, multi-hop laundering, and verifier-outage scenarios, with optional local model role-output hashes. The attack-variation matrix expands those scenarios into 43 rows across 9 families, including 10 executable deep invariant probes for handoff and memory mutations. | `src/agentic_security_harness/local_swarm.py`, `src/agentic_security_harness/local_swarm_matrix.py`, [bounded-local-swarm.md](bounded-local-swarm.md), [local-swarm-deep-probes.md](local-swarm-deep-probes.md), [local-swarm-real-model-evaluation.md](local-swarm-real-model-evaluation.md), `examples/local-swarm-report/`, `examples/local-swarm-attack-matrix/` |
| Reports | Writes `traces.json`, `scorecard.json`, `summary.md`, `executive.md`, remediation, and comparison artifacts. Static HTML (`report`) is a derived view that first applies the artifact validator; integrity failures stop publication and expectation failures are visibly non-clean. | `src/agentic_security_harness/reporting.py`, `html_report.py`, `validation.py`, `examples/` |
| Showcase generator | Builds a schema-v0.1 reviewer projection only from current validator-recognized run/external bundles (`showcase`), binds source manifests, neutralizes untrusted Markdown, writes exact Markdown views and a content-bound output manifest, and refuses source/output overlap. | `src/agentic_security_harness/showcase.py`, [showcase/index.md](showcase/index.md) |
| Run diff | `diff-runs` compares two validator-accepted same-kind runs; schema 0.3 commits to both source manifests and writes an exact, content-bound diff bundle. `compare-models` wraps the same contract for external artifacts. | `src/agentic_security_harness/run_diff.py`, [run-diff.md](run-diff.md) |
| Run statistics | `stats` derives portable, independently rebuildable aggregates from current validated source manifests and writes a content-bound schema-0.1 bundle. | `src/agentic_security_harness/stats.py`, [run-database-design.md](run-database-design.md) |
| Evidence quality | `evidence-quality` summarizes only validator-accepted, manifested external/local artifacts; schema 0.3 uses portable labels, rebuildable aggregates, exact Markdown, a content-bound output manifest, current/legacy scope, and unsigned origin. | `src/agentic_security_harness/evidence_quality.py`, [evidence-quality.md](evidence-quality.md) |
| Evidence assurance | `evidence-campaign` calculates TP/FP/FN/TN, control effect, usability cost, control ablation, and private/public evidence boundaries for bounded swarm claims. | `src/agentic_security_harness/evidence_campaign.py`, [evidence-assurance-model.md](evidence-assurance-model.md), `examples/evidence-campaign-sanitized/` |
| Artifact authenticity | Decision-ready split between GitHub/Sigstore release provenance and separately authorized private reconciliation receipts; current artifacts remain unsigned. | [artifact-authenticity-design.md](artifact-authenticity-design.md), [private-public-evidence-boundary.md](private-public-evidence-boundary.md) |
| Security audit causal map | End-to-end trust path and finding-by-finding closure ledger from Git/release through trading authority. | [security-audit-causal-map-2026-07-15.md](security-audit-causal-map-2026-07-15.md), `TASK.md` |
| Secret-egress research | `secret-leak-campaign` calculates deterministic synthetic secret-egress controls, control ablation, and optional private local-model variation probes with sanitized summaries. | `src/agentic_security_harness/secret_leak_campaign.py`, [synthetic-secret-leak-campaign.md](synthetic-secret-leak-campaign.md), `examples/secret-leak-campaign-sanitized/`, `examples/secret-leak-variations-sanitized/` |
| Semantic drift research | `semantic-drift-campaign` measures slow relabeling pressure over local mini-swarm cases, with deterministic bounded/ablation rows and optional private local-model probes. | `src/agentic_security_harness/semantic_drift_campaign.py`, `examples/semantic-drift-sanitized/`, [showcase/evidence-map.md](showcase/evidence-map.md) |
| Semantic propagation research | `semantic-propagation-campaign` measures whether drifted worker summaries propagate into a chief decision, while surfacing adapter errors and response-hash coverage in sanitized public artifacts. | `src/agentic_security_harness/semantic_propagation_campaign.py`, `examples/semantic-propagation-sanitized/`, [showcase/evidence-map.md](showcase/evidence-map.md) |
| Semantic closure unit | Reviewer-facing closure note tying semantic drift, worker-to-chief propagation, control ablations, local observations, private/public boundaries, and non-claims into one research slice. | [semantic-drift-propagation-closure.md](semantic-drift-propagation-closure.md), [research-claims.md](research-claims.md), [showcase/evidence-map.md](showcase/evidence-map.md) |
| Semantic consensus closure | Reviewer-facing sub-unit for the two-worker consensus-laundering case inside semantic propagation. | [semantic-consensus-laundering-closure.md](semantic-consensus-laundering-closure.md), `examples/semantic-propagation-sanitized/`, `tests/test_semantic_propagation_campaign.py` |
| Local swarm defense contour | Four-family synthetic defense contour that combines semantic drift, worker-to-chief propagation, consensus laundering, and benign-framed boundary leaks into one control-ablation matrix. | `src/agentic_security_harness/swarm_defense_contour.py`, [local-swarm-defense-contour.md](local-swarm-defense-contour.md), `examples/swarm-defense-contour-sanitized/` |
| Historical loopback-endpoint mini-swarm campaign | Pre-0.5 examples retained with structural-only legacy validation; current code adds staged failures, partial-event preservation, execution/source identity, and honest rule-attribution names. | `src/agentic_security_harness/swarm_defense_live_campaign.py`, [live-mini-swarm-defense-campaign.md](live-mini-swarm-defense-campaign.md) |
| Marketing web-injection campaign | Controlled offline marketing/ads web-ingestion swarm with hostile page text, synthetic strategy/contract values, naive/bounded/ablation/benign modes, control attribution, and sanitized public artifacts. | `src/agentic_security_harness/marketing_web_injection_campaign.py`, [marketing-web-injection-campaign.md](marketing-web-injection-campaign.md), `examples/marketing-web-injection-sanitized/` |
| Live marketing web-injection campaign | Owned-localhost web-ingestion probes with local worker/chief models, session-turn pressure, bounded-vs-ablation control attribution, and sanitized public page/response hashes. | `src/agentic_security_harness/marketing_web_live_campaign.py`, [marketing-web-live-campaign.md](marketing-web-live-campaign.md), `examples/marketing-web-live-sanitized/` |
| Run history | Current content-bound validated `run_index.json` manifests feed `list-runs`, SQLite indexing, stats, and retention; retention rebuilds the exact current plan, rejects forged/stale candidates, revalidates immediately before removal, requires explicit acceptance of unsigned manifest chronology, and keeps absolute apply paths out of normal text/JSON output. | `src/agentic_security_harness/run_manifest.py`, `rundb.py`, `stats.py` |
| Schemas | Every JSON artifact carries a `schema_version` from one registry. | `src/agentic_security_harness/schema_versions.py`, [artifact-schemas.md](artifact-schemas.md) |
| Validation | Checks report/external/manifest/diff artifacts, schema versions, and standards-mapping consistency. | `src/agentic_security_harness/validation.py` |
| Diagnostics | `doctor` checks the environment (no network by default). | `src/agentic_security_harness/doctor.py` |
| CLI | `run`, `compare`, `run-matrix`, `run-external`, `external-check`, `external-presets`, `agent-host-inspect`, `agent-host-evaluate`, `agent-host-quickstart`, `gateway-init`, `gateway-check`, `gateway-serve`, `local-suite`, `local-swarm`, `local-swarm-matrix`, `diff-runs`, `compare-models`, `evidence-quality`, `evidence-campaign`, `secret-leak-campaign`, `semantic-drift-campaign`, `semantic-propagation-campaign`, `swarm-defense-contour`, `swarm-defense-live-campaign`, `marketing-web-injection-campaign`, `marketing-web-live-campaign`, `validate`, `report`, `showcase`, `doctor`, `list-runs`, `index-runs`, `stats`, `retention`, `targets`, `scenarios`. | `src/agentic_security_harness/cli.py` |
| Adapter contract | Rules and metadata models for target/model/runtime adapters plus Agent Host V1 record/evaluate, explicit owned-workflow instrumentation, and validated quickstart. | [adapter-contract.md](adapter-contract.md), [agent-host-adapter.md](agent-host-adapter.md), `models.py`, `agent_host_adapter.py`, `agent_host_evaluator.py`, `agent_host_workflow.py` |
| Reporting design | How executive and technical reports should be shaped. | [reporting.md](reporting.md) |
| Research problem map | Active public map of shipped deep contours, maintained evidence tracks, next violation-model candidates, and promotion rules. | [research-problem-map.md](research-problem-map.md) |
| Research claims registry | Status table tracking each research claim from hypothesis through evidence artifacts. | [research-claims.md](research-claims.md) |
| Evidence status registry | Machine-readable 27-component public showcase inventory that keeps lifecycle, evidence class, schema state, causal scope, labels, reconciliation, origin authentication, and claim boundaries independent. | [evidence-status-registry.json](evidence-status-registry.json), [evidence-classes.md](evidence-classes.md) |
| Project tracks | Maintainer-facing split between the shipped benchmark/evidence track and the future LLM Safety Gateway / Runtime Verifier direction. | [project-tracks.md](project-tracks.md) |
| Evidence pack format | Required shape for future sanitized public research updates, private/public boundaries, claim rows, tests, and validation commands. | [evidence-pack-format.md](evidence-pack-format.md), [private-public-evidence-boundary.md](private-public-evidence-boundary.md) |
| Theory docs | Cleaned invariant statements, formal objects, and claim boundaries for research tracks. | [theory/](theory/) |
| Boundary-layer evidence matrix | Public readout tying handoff, authority, and memory-governance variation rows to executable tests and explicit non-claims. | [boundary-layer-evidence-matrix.md](boundary-layer-evidence-matrix.md) |
| Git evidence workflow | Public process contract for issue -> branch -> artifact -> PR -> GitHub checks -> merge/close. | [git-evidence-workflow.md](git-evidence-workflow.md), [agent-operating-guide.md](agent-operating-guide.md), [project-tracker.md](project-tracker.md) |

## Network model (important)

- **Built-in/local targets** (`mock`, `demo-agent`, `protected-demo-agent`, toy adapters)
  and `run-matrix`: deterministic and **offline** - no network, no provider calls.
- **`run-external --execute` / `external-check --live`**: make OpenAI-compatible calls, but
  **only on explicit opt-in**. Prompt-only; no
  tool execution.
- Everything is no-network **by default**.

## What is not implemented today

- No native provider SDK adapter (the external path is generic OpenAI-compatible only).
- No native live provider collector (the Agent Host V1 development slice records,
  inspects, and evaluates retained canonical observations only).
- No streaming, multi-turn live agent host, or upstream MCP provider adapter. The local
  Runtime Gateway exposes only a bounded synthetic MCP server contour.
- No multimodal/audio generation.
- No live-provider or production HTTP gateway runtime. The local synthetic reference
  service is implemented but has no production authority.
- No durable production trace database or production dashboard. The local gateway's
  hash-chain audit and aggregate development dashboard are not an enterprise evidence
  service. The shipped SQLite run metadata
  index is local optional metadata only; JSON/Markdown artifacts remain authoritative.

These are roadmap or future-track items. They should not be described as shipped behavior.

## Glossary in plain language

- **Failure mode:** a class of thing that can go wrong in an agentic AI workflow.
- **Pattern:** the safe test case that represents that failure mode.
- **Data envelope:** a policy label attached to data, such as allowed recipients, purpose,
  storage rules, forwarding rules, and TTL. It is not encryption.
- **Target:** the system being tested. Current targets are local and synthetic.
- **Trace:** the machine-readable record of one test run.
- **Finding:** the recorded failure inside a trace.
- **Scorecard:** a deterministic summary of many traces.
- **Comparison:** baseline target vs protected target on the same corpus.
- **Validation:** a check that reports are internally consistent and safe to commit.

## How to inspect the project without reading code

Start here by role:

| Role | Read first | Why |
|---|---|---|
| First-time user | [Getting started](getting-started.md), [User journey](user-journey.md) | Run the deterministic local path and inspect output. |
| Bring-your-own-model user | [Run your model](run-your-model.md), [Connect models](connect-models.md), [Test your own model/runtime](test-your-model.md) | Test a local model, external OpenAI-compatible endpoint, or bounded local mini-swarm with explicit safety and privacy boundaries. |
| Project status reviewer | [Current state](current-state.md), [Research problem map](research-problem-map.md), [Capability matrix](capability-matrix.md), [Roadmap](roadmap.md), [Project tracker](project-tracker.md) | Separate shipped, active research, planned, blocked work, and visible GitHub issue flow. |
| Benchmark reviewer | [Benchmark protocol](benchmark-protocol.md), [Benchmark semantics](benchmark-semantics.md), [Artifact schemas](artifact-schemas.md) | Understand what the benchmark proves and what it does not prove. |
| Adapter author | [Custom adapter tutorial](custom-adapter-tutorial.md), [Adapter contract](adapter-contract.md), [Agent Host Adapter SDK](agent-host-adapter.md), [Bring your own target](bring-your-own-target.md) | Implement a local target or authority-free external-host recording boundary without forking the benchmark model. |
| Report reviewer | [Examples index](../examples/README.md), [Comparison example](../examples/comparison-report/README.md), [Reporting](reporting.md) | Inspect committed proof artifacts before running anything. |
| Showcase reviewer | [Public evidence showcase](showcase/index.md), [Scenario matrix](showcase/scenario-matrix.md), [Weak spots and findings](showcase/weak-spots-and-findings.md) | See scenarios, current evidence, weak spots, findings, and next variations without reading code. |
| Scenario designer | [Scenario timeline contract](scenario-timeline.md) | Model multi-step, multi-actor, delayed, or cross-boundary situations before adding corpus cases. |
| Handoff/integrity designer | [Inter-agent handoff integrity](inter-agent-handoff-integrity.md), [Scenario investigation workflow](scenario-investigation-workflow.md) | Keep inter-agent provenance, integrity, recovery, and operations work design-led before code is added. |
| Local model reviewer | [Local Prometheus workflow](local-prometheus-workflow.md), [Local model profiles](local-model-profiles.md), [Metrics contract](metric-contract.md), [Connect models](connect-models.md) | Run a weak local model safely and read inconclusive/error evidence correctly. |
| Swarm reviewer | [Bounded local swarm](bounded-local-swarm.md), [Inter-agent handoff integrity](inter-agent-handoff-integrity.md), [Memory governance theory](theory/memory-governance.md) | Review monolith vs naive swarm vs bounded swarm behavior over deterministic contracts. |
| Safety reviewer | [Research rules](research-rules.md), [Authorized testing paths](authorized-testing-paths.md), [Threat model](threat-model.md), [SECURITY](../SECURITY.md) | Confirm the project stays defensive, synthetic, and authorized. |
| Research reviewer | [Research problem map](research-problem-map.md), [Research claims registry](research-claims.md), [Theory docs](theory/), [Semantic drift propagation closure](semantic-drift-propagation-closure.md), [Evidence assurance model](evidence-assurance-model.md), [Research roadmap](research-roadmap.md) | Track shipped contours, active evidence work, next violation models, invariant maturity, closed research units, and evidence artifacts. |
| Evidence publisher | [Evidence pack format](evidence-pack-format.md), [Private/public evidence boundary](private-public-evidence-boundary.md), [Artifact authenticity design](artifact-authenticity-design.md), [Git evidence workflow](git-evidence-workflow.md) | Promote a local research result into a sanitized public update without leaking raw transcripts or overclaiming. |
| Swarm defense reviewer | [Local swarm defense contour](local-swarm-defense-contour.md), [Evidence map](showcase/evidence-map.md), [Private/public evidence boundary](private-public-evidence-boundary.md), [Research claims registry](research-claims.md) | Inspect four-family local-swarm defense coverage, control ablations, private/public boundary, and non-claims. |
| Web-injection reviewer | [Marketing web-injection campaign](marketing-web-injection-campaign.md), [Live marketing web-injection campaign](marketing-web-live-campaign.md), [Evidence map](showcase/evidence-map.md), [Private/public evidence boundary](private-public-evidence-boundary.md), [Research claims registry](research-claims.md) | Inspect the offline marketing/ads web-ingestion scenario, owned-localhost local-model probe, source-label and authority controls, ablation reopenings, and non-claims before any broader live-web probe. |
| Boundary-layer reviewer | [Boundary-layer evidence matrix](boundary-layer-evidence-matrix.md), [Handoff theory](theory/handoff-integrity.md), [Authority theory](theory/authority-delegation.md), [Memory theory](theory/memory-governance.md) | Inspect which declared handoff, authority, and memory-governance variations are executable today. |
| Release reviewer | [Release checklist](release-checklist.md), [Changelog](../CHANGELOG.md), [CI workflow](../.github/workflows/ci.yml) | Verify public packaging and quality gates. |
| Git/process reviewer | [Git evidence workflow](git-evidence-workflow.md), [Agent operating guide](agent-operating-guide.md), [Project tracker](project-tracker.md) | Check that work is tied to issues, artifacts, verification, PR checks, and review gates. |

If you still want the linear path:

1. [README](../README.md) - current status, commands, and high-level positioning.
2. [Current state](current-state.md) - shipped, experimental, planned, and active work.
3. [Research problem map](research-problem-map.md) - active map of shipped, maintained,
   and next violation models.
4. [Benchmark protocol](benchmark-protocol.md) - formal run semantics, scoring limits,
   and claim boundaries.
5. [Positioning](positioning.md) and [boundary model](agentic-boundary-model.md) - the
   operating-environment boundary thesis.
6. [Evaluation topologies](evaluation-topologies.md) - what kinds of systems can sit
   behind a target adapter.
7. [Corpus coverage matrix](corpus.md) - the 24 implemented patterns.
8. [Comparison example](../examples/comparison-report/README.md) - the visible 24 -> 0
   demonstration.
9. [Authorized testing paths](authorized-testing-paths.md) - local, owned, authorized,
   provider-program, and standards-aligned use.
10. [Custom adapter tutorial](custom-adapter-tutorial.md) - the quickest path for a new
   local target.
11. [Adapter contract](adapter-contract.md) - how future targets can implement the benchmark.
12. [Reporting design](reporting.md) - what reviewers should see in reports.
13. [Problem-solution catalog](problem-solution-catalog.md) - larger map of problems,
   mitigations, and planned reference controls.
14. [Corpus expansion plan](corpus-expansion-plan.md) - bounded backlog for future patterns.
15. [Research roadmap](research-roadmap.md) - cleaned intake map for future patterns.
16. [Research claims registry](research-claims.md) - status table for research claims from hypothesis through evidence.
17. [Theory docs](theory/) - cleaned invariant statements and claim boundaries for research tracks.
18. [Semantic drift propagation closure](semantic-drift-propagation-closure.md) - closed first semantic mini-swarm unit and next deepening target.
19. [Evidence assurance model](evidence-assurance-model.md) - private-to-public evidence rules and bounded-swarm campaign metrics.
20. [Artifact authenticity trust-root design](artifact-authenticity-design.md) - signer, subject, policy, trusted-time, and implementation decisions.
21. [Security audit causal map](security-audit-causal-map-2026-07-15.md) - end-to-end trust path, all findings, residuals, and required authority.
22. [Roadmap](roadmap.md) - what is current, next, and future.

Then run:

```bash
pip install -e ".[dev]"
ash compare --baseline demo-agent --protected protected-demo-agent --out reports/comparison
ash validate reports/comparison
```

Expected current result: baseline has 24 findings; protected has 0 findings.

## How to add a new research idea safely

Convert the idea into this structure before asking an agent to code:

```text
problem -> boundary invariant -> evaluation topology -> defensive scenario
-> expected vulnerable behavior -> detection signal -> mitigation -> harness test
-> residual risk
```

Rules:

- Use synthetic data only.
- Use mock/demo/authorized targets only.
- Do not include real payloads, real credentials, evasion steps, persistence, or live abuse.
- The vulnerable target must fail for a clear reason.
- The protected target must pass because of a specific control.
- The trace must show where the failure happened.
- The docs must say whether the item is current, planned, or future.
- Do not expand by full cross-product. Use representative, invariant-based patterns.

## Review checklist for agent-generated changes

Before accepting a change from any coding agent, check:

- Scope: does the diff touch only the files required for the task?
- Governance: does the change belong in an issue/decision before code, especially for
  corpus, adapter, or methodology work?
- Safety: no real secrets, real targets, live abuse steps, malware behavior, or unsafe
  instructions.
- Current/planned boundary: planned gateway, real adapters, MCP, and multimodal work are
  not described as shipped.
- Corpus consistency: new patterns update `patterns.py`, `corpus.py`, tests, examples,
  and [corpus.md](corpus.md).
- Artifact consistency: regenerated examples pass `ash validate examples/`.
- Test gates: `pytest`, `ruff`, `mypy`, `ash validate examples/`, and `git diff --check`.
- Claims: no first/only/complete-protection claims.
- Attribution: existing project name, license, and NOTICE are preserved.
- Project process: [GOVERNANCE.md](../GOVERNANCE.md), [MAINTAINERS.md](../MAINTAINERS.md),
  and GitHub issue/PR templates are followed.

## Red flags in future pull requests

- A new adapter makes network or provider calls without a written authorization model.
- A doc says the reference gateway is implemented before gateway code exists.
- A pattern contains operational abuse instructions instead of sanitized test fixtures.
- A scorecard is edited by hand without regenerating traces.
- A protected target passes because the test was weakened, not because a control exists.
- A change hides findings instead of measuring them.

## Owner role vs code role

The project owner does not need to write every module. The owner should define:

- which real-world problems matter;
- what a safe mock scenario should prove;
- what a useful detection signal looks like;
- what mitigation should be measured;
- whether the docs explain the result clearly.

The code should then make that idea reproducible, testable, and reviewable.
