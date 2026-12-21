# Documentation map

Use this page to enter the project by task instead of browsing more than one hundred
research and contract files.

## Start here

| Goal | Document |
|---|---|
| Install and reproduce the first local report | [Getting started](getting-started.md) |
| Create a guarded document job with 1.13.0 | [Document workflow](document-workflow.md), [clean-install replay](document-workflow-replay.md) and [release evidence](releases/v1.13.0.md) |
| Use the earlier configured writer (1.11.0) | [Guarded workspace writer](guarded-workspace-writer.md) and [historical release evidence](releases/v1.11.0.md) |
| Reproduce guarded actual writes in fresh fixtures (1.9.0) | [Controlled file workflow](controlled-file-workflow.md) |
| Install the current 1.13.0 release with exact subjects | [Release evidence](releases/v1.13.0.md) and [installed ecosystem route](../examples/installed-ecosystem/README.md#current-published-1130) |
| Prepare one bounded external reproduction | [External pilot](external-pilot.md) |
| Connect a declared garak JSON plan to Quarantine/Gateway | [Experimental garak plan connector (published in 1.7.0)](garak-plan-connector.md) |
| Distinguish tool invocation from its status and result | [PyRIT Gateway example](../examples/pyrit-gateway/README.md) (optional, source only) |
| Understand what is shipped versus planned | [Current state](current-state.md) |
| Inspect the latest real-model chain result and its limits | [Twelve-call proposal-contract follow-up](ollama-quarantine-adapter.md#proposal-contract-follow-up-2026-09-26) |
| Use the repository-owned prompt helper with the published native adapter | [Explicit proposal protocol](../examples/installed-ecosystem/README.md#explicit-proposal-protocol-and-real-model-follow-up) |
| Compare supported modes and their limits | [Capability matrix](capability-matrix.md) |
| Interpret PASS, finding, inconclusive, and adapter error | [Benchmark semantics](benchmark-semantics.md) |
| Build a local target adapter | [Custom adapter tutorial](custom-adapter-tutorial.md) |
| Integrate an owned agent workflow offline | [Agent Host Adapter V1](agent-host-adapter.md) |
| Validate an optional security component contract | [Extension SDK V1](extension-sdk.md) |
| Review the opt-in admission and non-executing Gateway-decision seam | [Quarantine Connector V1](quarantine-connector.md) |
| Use the opt-in advisory/source-receipt-to-Gateway APIs | [Advisory-to-Gateway Connector V1](advisory-gateway-connector.md) |

## Security and evidence

| Goal | Document |
|---|---|
| Review trust boundaries and abuse cases | [Threat model](threat-model.md) |
| Understand the stable target boundary | [Target adapter contract](adapter-contract.md) |
| Inspect evidence limitations and status | [Evidence classes](evidence-classes.md) |
| Review schema compatibility | [Artifact schemas](artifact-schemas.md) |
| Validate standards mappings and caveats | [Standards mapping](standards-mapping.md) |

## Operators and maintainers

| Goal | Document |
|---|---|
| See product and research sequencing | [Roadmap](roadmap.md) |
| Follow repository-specific agent safety rules | [Agent operating guide](agent-operating-guide.md) |
| Prepare or verify package publication | [Release to PyPI](release-to-pypi.md) |
| Review project governance | [Governance](../GOVERNANCE.md) |
| Report a vulnerability | [Security policy](../SECURITY.md) |

## Research archive

Files not listed above are retained because many are exact contract descriptions,
experiment status records, evidence projections, or bounded research notes. Their presence
does not mean every contour is a shipped product capability. Use
[Current state](current-state.md) and the [Capability matrix](capability-matrix.md) as the
authoritative navigation layer before relying on a specialized page.

Private prompts, raw model conversations, credentials, runtime databases, and private
custody evidence are intentionally not public documentation artifacts.
