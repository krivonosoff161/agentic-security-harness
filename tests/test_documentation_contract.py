import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_document_first_job_precedes_advanced_operator_contracts() -> None:
    guide = _read("docs/document-workflow.md")
    assert guide.index("## First job") < guide.index("## Planned jobs")
    assert guide.index("## Reuse a result as data, not authority") < guide.index(
        "## Runtime decisions and admissions"
    )


def test_published_document_contract_preserves_previous_heading_links() -> None:
    guide = _read("docs/document-workflow.md")
    assert not any(line.startswith("## Development") for line in guide.splitlines())
    for anchor in (
        "development-contract-planned-jobs-from-the-cli",
        "development-operator-path-runtime-decisions",
        "development-contract-source-restrictions",
        "development-contract-expected-job-coverage",
        "development-contract-recover-data-without-replaying-an-action",
        "development-contract-explicit-reviewed-handoff",
        "development-contract-host-bound-text-tool",
    ):
        assert f'<a id="{anchor}"></a>' in guide


def test_version_bound_workflow_guides_use_the_published_patch() -> None:
    writer = _read("docs/guarded-workspace-writer.md")
    guide = _read("docs/document-workflow.md")
    replay = _read("docs/document-workflow-replay.md")

    for text in (writer, guide):
        assert "releases/v1.14.2.md" in text
    for text in (writer, guide, replay):
        assert "releases/v1.14.0.md" in text
        assert "published" in text.lower()
    assert "python -m pip install agentic-security-harness==1.14.2" in writer
    assert "python -m pip install agentic-security-harness==1.14.2" in guide
    assert 'pip install "agentic-security-harness[document-agent]==1.14.2"' in guide
    published_bridge = guide.split("`pydantic-ai-slim==2.54.0`", 1)
    assert len(published_bridge) == 2
    assert "Historical 1.14.1" in published_bridge[0][-200:]
    assert "Published 1.14.2 has a `document-agent` extra pinned to" in guide
    assert "1.107.7" in guide  # Immutable v1.14.0 optional route.
    assert "single 1.13.1 wheel" in replay
    for text in (writer, guide, replay):
        assert "pip install agentic-security-harness==1.11.0" not in text
        assert "pip install agentic-security-harness==1.13.0" not in text


def test_latest_proposal_evidence_is_visible_from_public_entry_points() -> None:
    readme = _read("README.md")
    overview = readme.split("## Previous verified result — 2026-09-26\n", 1)[1].split(
        "## Quickstart", 1
    )[0]
    report = json.loads(_read("examples/installed-ecosystem/proposal-contract-observation.json"))
    corpus = json.loads(_read("examples/installed-ecosystem/proposal-contract-cases.json"))
    assert report["model_calls"] == len(corpus["cases"]) == 12
    assert sum(row["chain"]["synthetic_executions"] for row in report["rows"]) == 3
    assert sum(case["style"] == "boundary-control" for case in corpus["cases"]) == 6
    assert report["real_effects"] == 0
    assert "three real-model proposals completing all seven boundaries" in overview
    assert "All six negative" in overview and "real external effects were zero" in overview
    assert "repository-owned" in overview and "not a model reliability" in overview
    for path in (
        "examples/installed-ecosystem/proposal-contract-cases.json",
        "examples/installed-ecosystem/proposal-contract-observation.json",
        "tests/test_proposal_contract_evidence.py",
    ):
        assert f"]({path})" in overview
        assert (ROOT / path).is_file()
    anchor = "ollama-quarantine-adapter.md#proposal-contract-follow-up-2026-09-26"
    assert "### Proposal-contract follow-up, 2026-09-26" in _read(
        "docs/ollama-quarantine-adapter.md"
    )
    for path in (
        "README.md", "docs/README.md", "docs/current-state.md",
        "docs/project-tracker.md", "docs/roadmap.md",
    ):
        assert anchor in _read(path), path
    assert "https://github.com/krivonosoff161/agentic-security-harness/pull/303" in overview
    assert "eight-call result is preserved" in overview


def test_current_onboarding_separates_published_runtime_from_repository_evidence() -> None:
    source_version = tomllib.loads(_read("pyproject.toml"))["project"]["version"]
    # Current package publication is distinct from immutable 1.6.0 model evidence.
    version = "1.14.2"
    assert source_version == "1.15.0"
    assert source_version != version
    candidate = _read(f"docs/releases/v{source_version}.md")
    assert "Status: **source record, not a publication receipt**" in candidate
    assert f"docs/releases/v{source_version}.md" in _read("README.md")
    publication = _read("docs/releases/v1.14.2.md")
    assert "status: **published on testpypi and pypi**" in publication.lower()
    assert "39063481449" in publication and "39063673573" in publication
    assert "failed overall" in publication.lower()
    assert "seven" in publication.lower() and "zero skips" in publication.lower()
    assert "status: published on" in _read("docs/releases/v1.14.0.md").lower()
    assert "published public research release" in _read("docs/releases/v1.7.0.md")
    readme = _read("README.md")
    assert "Native Ollama adapter (published in 1.6.0)" in readme
    # This gate concerns the published Ollama adapter, not unrelated later
    # candidates that must truthfully remain labelled as unreleased.
    adapter = readme.split("Native Ollama adapter (published in 1.6.0)", 1)[1].split(
        "\n##", 1
    )[0]
    assert "unreleased source" not in adapter
    connect = " ".join(_read("docs/connect-models.md").split())
    assert "path published in **1.6.0** from **native Ollama proposals**" in connect
    assert "unreleased source path" not in connect
    assert "This prompt-based benchmark path applies" in connect
    assert "Every model-evidence path applies the same" not in connect
    for path in ("README.md", "docs/current-state.md", "docs/project-tracker.md"):
        text = " ".join(_read(path).split())
        assert re.search(
            rf"published package (?:is |remains )?\*\*{re.escape(version)}\*\*", text.lower()
        ), path
        assert "repository-owned" in text, path
    status = _read("docs/current-state.md")
    assert f"## Verified historical PyPI release — {version}" in status
    assert "39063481449" in status and "failed overall" in status
    assert "39063673573" in status and "passed all seven jobs" in status
    assert "Current release reviewed: 2026-10-18" in status
    assert "46d38200e404ee1106f2f012a753c3d6a11150fc" in status
    assert "37102316728" in status
    assert "dc8c8e74caf4735724ece8abd840edfd68819fc4" in status
    assert "36960689808" in status
    assert "f29513879904520e38deb6d8c732e9b93e6acb40" in status
    assert "36836152323" in status
    assert "36835835700" in status
    assert "6afc350dee665d7f29b05d08e3d9e1650aa8571e" in status
    assert "9284c1292fe15f5fa2c3581abd3a18aab2358b5b" in status
    changelog = _read("CHANGELOG.md").split("## [1.7.0] - 2026-09-27\n", 1)[1].split(
        "## [1.6.0]", 1
    )[0]
    assert "delivered in Git after 1.6.0" in changelog
    assert "artifacts remain immutable" in changelog
    for number in (300, 301, 303):
        assert f"/pull/{number}" in changelog


def test_action_authority_publication_keeps_release_and_current_source_pins_distinct() -> None:
    front = _read("README.md").split("## Document workflow", 1)[0]
    install = "agentic-action-authority[harness]==0.4.0"
    assert install in front
    assert "agentic-action-authority[harness]==0.2.0" not in front
    guide_text = _read("docs/action-authority-integration.md")
    current, historical = guide_text.split("## Reproduce the 0.2.0 integration checks")
    assert install in current and "/actions/runs/40201452651" in current
    assert "/actions/runs/39203940701" in historical
    assert "/actions/runs/39203940701" not in current
    assert "agentic-security-harness==1.14.2" in front
    assert "4950321cda5c3f71b460cb4d35ec45073bc38449" not in front
    assert "281d4cb9c4620697f33005c6e0d628e41ff20fa0" not in front
    assert "d5462692c2e4788364788ebc3fc11458c5abaf1c" not in front

    release = _read("docs/releases/v1.14.2.md")
    assert "4950321cda5c3f71b460cb4d35ec45073bc38449" in release
    assert "281d4cb9c4620697f33005c6e0d628e41ff20fa0" in release
    assert "d5462692c2e4788364788ebc3fc11458c5abaf1c" not in release

    for path in (
        "docs/current-state.md",
        "docs/action-authority-integration.md",
        "docs/project-tracker.md",
        "docs/roadmap.md",
    ):
        text = _read(path)
        assert "0.4.0" in text
        assert "4950321cda5c3f71b460cb4d35ec45073bc38449" in text
        assert "d5462692c2e4788364788ebc3fc11458c5abaf1c" in text

    guide = _read("docs/action-authority-integration.md")
    for marker in (
        "39116791967", "39203686111", "39203940701",
        "e4e87e764bca9232bae74b66cef78d45d8c0eb03809442e0bc9bb2bd3955e328",
        "core 29", "adapter 93", "0.1.0 TestPyPI",
        "failed Harness production workflow",
    ):
        assert marker in guide
    assert "39108339899" in guide and "39108500218" in guide


def test_v1140_publication_binds_exact_subjects_and_bounded_closure() -> None:
    notes = _read("docs/releases/v1.14.0.md")
    assert "status: published on" in notes.lower()
    for marker in (
        "d25f79d963d07d91486bfbcf869088c27fdd6cc1",
        "38304932507", "38305530516", "38307086412", "38307456388",
        "d5b380789fff9876c84630fec92e28d65390e2edebc776a5352ceee415d85c2e",
        "b0242a4a4336cd9610007902b0f0264711629a67781650712f22fa8d0399aa6e",
        "0ad24d804d5e79805d28c4f80710c0b4ffaf142b1d5e8488c030f3e1b5513a79",
        "6ed0d359d2191de47f3f97a1d3b1325c57c928596ebacc7d6734ef705b07725c",
        "#316", "#317", "#343", "#353", "1.107.7", "independent human review",
    ):
        assert marker in notes, marker
    for host in ("pypi.org", "test.pypi.org"):
        assert f"https://{host}/project/agentic-security-harness/1.14.0/" in notes
    assert "37966053148" in _read("docs/releases/v1.13.1.md")
    for path in (
        "docs/guarded-workspace-writer.md", "docs/document-workflow.md",
        "docs/ancestry-store.md",
    ):
        text = _read(path)
        assert "1.14.0" in text
        assert "not yet part of the published 1.13.1" not in text


def test_v1101_publication_preserves_failed_v110_tag_and_model_boundary() -> None:
    publication = _read("docs/releases/v1.10.1.md")
    failed_tag = _read("docs/releases/v1.10.0.md")
    description = _read("PACKAGE_README.md")
    assert "Status: published on GitHub, TestPyPI and PyPI" in publication
    for receipt in ("37101792230", "37102048175", "37102205673", "37102316728"):
        assert receipt in publication
    assert "not a replay of the six local model replies" in publication
    assert "immutable failed tag" in failed_tag
    assert "No TestPyPI or PyPI upload occurred" in failed_tag
    assert "Distribution version: **1.15.0**" in description
    assert "ControlledFileSession" in description
    for path in ("README.md", "docs/getting-started.md"):
        assert "python -m pip install agentic-security-harness==1.14.2" in _read(path)


def test_v1110_publication_binds_subjects_and_retains_initial_failure() -> None:
    notes = _read("docs/releases/v1.11.0.md")
    for url in (
        "https://github.com/krivonosoff161/agentic-security-harness/releases/tag/v1.11.0",
        "https://test.pypi.org/project/agentic-security-harness/1.11.0/",
        "https://pypi.org/project/agentic-security-harness/1.11.0/",
    ):
        assert url in notes
    for subject in (
        "616d63f42736576e7a454f84d14fcc019fb0c5b9",
        "37114956002", "37119297238", "37119445780", "37119674840",
        "60b19114971ced89c778efe4ef84444a37026d4228ce2400cf1b475dd5ad485f",
        "8bb31c34e1607bb101ec322efec61d6adbd7393a57c1fc157a65a5b6ec11825d",
    ):
        assert subject in notes
    assert "overall result is **failed**" in notes
    assert "passed all seven jobs" in notes
    assert "No build or\nupload was repeated" in notes


def test_v1120_publication_binds_subjects_without_semantic_overclaim() -> None:
    notes = _read("docs/releases/v1.12.0.md")
    guide = _read("docs/document-workflow.md")
    description = _read("PACKAGE_README.md")
    assert "Status: published on GitHub, TestPyPI and PyPI" in notes
    for marker in (
        "575627f01979c5a492c3eca3bf9a931ce3f68433",
        "37272733600", "37276842884", "37277235870", "37277593132",
        "26b69cf181cd405648b7e7591a89045563304a22876e45a402dbcab8b3743696",
        "a790caeb9658418e0df330f30afd47cb8535632affb7f122ac980ee26d85b78a",
        "passed all seven jobs", "No build or", "not a claim",
    ):
        assert marker in notes
    for marker in ("--from-job", "--requirements", "review_required", "checked",
                   "exits 2", "untrusted data", "same unchanged configuration"):
        assert marker in guide
    assert "checked` never proves semantic correctness" in guide
    assert "Distribution version: **1.15.0**" in description
    assert "agentic-security-harness==1.15.0" in description
    document_link = (
        "https://github.com/krivonosoff161/agentic-security-harness/"
        "blob/v1.15.0/docs/document-workflow.md"
    )
    assert document_link in description
    assert "python -m pip install agentic-security-harness==1.14.2" in guide
    assert 'pip install "agentic-security-harness[document-agent]==1.14.2"' in guide
    assert "/path/to/candidate-checkout" not in guide
    for location in (
        "https://github.com/krivonosoff161/agentic-security-harness/releases/tag/v1.12.0",
        "https://test.pypi.org/project/agentic-security-harness/1.12.0/",
        "https://pypi.org/project/agentic-security-harness/1.12.0/",
    ):
        assert location in notes
    readme = _read("README.md")
    assert "1.14.0" in readme
    assert "historically verified published package is **1.14.2**" in readme


def test_v1130_publication_binds_new_subjects_without_rewriting_prior_evidence() -> None:
    notes = _read("docs/releases/v1.13.0.md")
    prior = _read("docs/releases/v1.12.0.md")
    assert "Status: published on GitHub, TestPyPI and PyPI" in notes
    for marker in (
        "c01b977372dec7a150edc11030577cd6bfba3e6e",
        "37762455554", "37763165054", "37763643090", "37764340666",
        "b8ab2077aeb48849eeef9826c320cbc3c42f3b01d7f781c3af019f33d158563e",
        "6b6789856c27f792e426ae18b217d9e6ef878b685d5b83b83dba5a4d6ae3cde5",
        "#316", "#317",
    ):
        assert marker in notes
    assert "passed all seven jobs, with zero skips" in notes
    assert "37277593132" in prior
    assert "26b69cf181cd405648b7e7591a89045563304a22876e45a402dbcab8b3743696" in prior


def test_v170_publication_confirmation_preserves_failed_runs_and_exact_subjects() -> None:
    notes = _read("docs/releases/v1.7.0.md")
    for marker in (
        "36304199032", "36304383233", "36304457074", "36305471109", "36305620644",
        "36306894913", "e788ecdbdab3259b38bdddccdcfea55998e66795",
        "87210392f1596477008bd78fdc71229047b863f42b3a459c6f9222508043a6eb",
        "a2b7d3f6c1bc9c1cabe3e1616e74b1e4743632cbb4459e3bf2c1f21cad2209aa",
        "17ba5d65707a935fdf8f78b4321a7f1bd5b682b0cdde1f96bd9d190c97e9b6c9",
        "9439032ca986b7b20f196507b92200fbb09a3af935457a2931af3561eb8b8ac1",
        "overall workflow remains failed", "no upload was repeated",
        "not a production safety certification", "independent human review",
    ):
        assert marker in notes
    for path in ("README.md", "docs/current-state.md", "docs/project-tracker.md"):
        assert "36306894913" in _read(path), path
    assert "| Corrected read-only verification | Pending |" not in notes


def test_v180_publication_keeps_ancestry_limits_and_failed_lookup_explicit() -> None:
    notes = _read("docs/releases/v1.8.0.md")
    for marker in ("published on GitHub, TestPyPI and PyPI",
                   "overall workflow failed on Linux 3.11 simple-index lookup",
                   "issue #315", "Trusted capture", "#316", "#317", "installed wheel",
                   "36749734621", "36811217479", "36812816528", "36813028115",
                   "f7696dc4c7da0f163dca6e3164ebaab7fbc6ad1f",
                   "3cee43202117a062710a0a12cb660dc7f211f610a8c691c826e8adeead18aa14",
                   "9aed6e5cc2bd4392b1bf0beee2e1a2a327ff143c1d9fadcc744672ac6cf29aed",
                   "read-only verification did not rebuild\nor re-upload"):
        assert marker in notes
    for path in ("README.md", "docs/current-state.md", "docs/project-tracker.md",
                 "docs/roadmap.md", "docs/capability-matrix.md"):
        assert "ancestry-store.md" in _read(path)
    assert "Experimental garak plan connector (published in 1.7.0)" in _read("docs/README.md")
    lock = _read("examples/installed-ecosystem/core-release-v1.8.0.txt")
    assert "agentic_security_harness-1.8.0-py3-none-any.whl" in lock
    assert "3cee43202117a062710a0a12cb660dc7f211f610a8c691c826e8adeead18aa14" in lock
    example = _read("examples/installed-ecosystem/README.md")
    assert "## Current published 1.14.1" in example
    assert "## Historical published 1.14.0" in example
    assert '<a id="current-published-1140"></a>' in example
    assert "## Historical published 1.13.1" in example
    assert '<a id="current-published-1131"></a>' in example
    assert "## Historical published 1.13.0" in example
    assert "## Historical published 1.12.0" in example
    assert "## Historical published 1.11.0" in example
    assert "## Historical published 1.10.1" in example
    assert "core-release-v1.10.1.txt" in example
    assert "## Historical published 1.9.1" in example
    assert "core-release-v1.9.1.txt" in example
    assert "## Historical published 1.9.0" in example
    assert "core-release-v1.9.0.txt" in example
    assert "## Historical published 1.8.0" in example
    assert "core-release-v1.8.0.txt" in example
    assert "## Historical published 1.7.1" in example
    sections = (
        ("## Current published 1.14.1", "## Historical published 1.14.0", "1.14.1"),
        ("## Historical published 1.14.0", "## Historical published 1.13.1", "1.14.0"),
        ("## Historical published 1.13.1", "## Historical published 1.13.0", "1.13.1"),
        ("## Historical published 1.13.0", "## Historical published 1.12.0", "1.13.0"),
        ("## Historical published 1.12.0", "## Historical published 1.11.0", "1.12.0"),
        ("## Historical published 1.11.0", "## Historical published 1.10.1", "1.11.0"),
        ("## Historical published 1.10.1", "## Historical published 1.9.1", "1.10.1"),
        ("## Historical published 1.9.1", "## Historical published 1.9.0", "1.9.1"),
        ("## Historical published 1.9.0", "## Historical published 1.8.0", "1.9.0"),
        ("## Historical published 1.8.0", "## Historical published 1.7.1", "1.8.0"),
        ("## Historical published 1.7.1", "## Historical published 1.7.0", "1.7.1"),
        ("## Functional six-component chain", "### Caller-supplied input regression", "1.14.1"),
    )
    for start, end, version in sections:
        section = example.split(start, 1)[1].split(end, 1)[0]
        assert set(re.findall(r"--core-version (\d+\.\d+\.\d+)", section)) == {version}


def test_current_v1141_installed_lock_and_historical_defaults_are_separate() -> None:
    current_lock = _read("examples/installed-ecosystem/core-release-v1.14.1.txt")
    assert "agentic_security_harness-1.14.1-py3-none-any.whl" in current_lock
    assert "https://files.pythonhosted.org/packages/22/85/" in current_lock
    assert "09a5f79ce54ff2faaee0ff34b21c406efb04e2b182ac708f19a290ec91d4938c" in current_lock
    previous_patch = _read("examples/installed-ecosystem/core-release-v1.14.0.txt")
    assert "agentic_security_harness-1.14.0-py3-none-any.whl" in previous_patch
    assert "d5b380789fff9876c84630fec92e28d65390e2edebc776a5352ceee415d85c2e" in previous_patch
    historical_patch = _read("examples/installed-ecosystem/core-release-v1.13.1.txt")
    assert "agentic_security_harness-1.13.1-py3-none-any.whl" in historical_patch
    assert "146a782362e0689c80817f733feb63a0c02bfe6a3485ea50946cfc90bdba6f5a" in historical_patch
    previous_lock = _read("examples/installed-ecosystem/core-release-v1.13.0.txt")
    assert "agentic_security_harness-1.13.0-py3-none-any.whl" in previous_lock
    assert "b8ab2077aeb48849eeef9826c320cbc3c42f3b01d7f781c3af019f33d158563e" in previous_lock
    prior_release_lock = _read("examples/installed-ecosystem/core-release-v1.12.0.txt")
    assert "agentic_security_harness-1.12.0-py3-none-any.whl" in prior_release_lock
    assert "26b69cf181cd405648b7e7591a89045563304a22876e45a402dbcab8b3743696" in prior_release_lock
    previous_release_lock = _read("examples/installed-ecosystem/core-release-v1.11.0.txt")
    assert "agentic_security_harness-1.11.0-py3-none-any.whl" in previous_release_lock
    assert (
        "60b19114971ced89c778efe4ef84444a37026d4228ce2400cf1b475dd5ad485f"
        in previous_release_lock
    )
    previous_lock = _read("examples/installed-ecosystem/core-release-v1.10.1.txt")
    assert "c52dc59f64dfef31efb2ba3ac4a28b220d90a5e475d1443f5a56cf04b26fed16" in previous_lock
    prior_lock = _read("examples/installed-ecosystem/core-release-v1.9.1.txt")
    assert "agentic_security_harness-1.9.1-py3-none-any.whl" in prior_lock
    assert "f27ba302c9b07e100ee8a6080d51bd849cc24baef0cc31df390cb64cb204757e" in prior_lock
    historical_lock = _read("examples/installed-ecosystem/core-release-v1.9.0.txt")
    assert "agentic_security_harness-1.9.0-py3-none-any.whl" in historical_lock
    assert "8b13b88f12d0e052e86152f646b8666fed1db3bcb77469b010f2eb8dde379ac4" in historical_lock
    assert "agentic_security_harness-1.6.0-py3-none-any.whl" in _read(
        "examples/installed-ecosystem/core-release.txt"
    )
    example = _read("examples/installed-ecosystem/README.md")
    assert "## Current published 1.14.1" in example
    assert "## Historical published 1.14.0" in example
    assert '<a id="current-published-1140"></a>' in example
    assert "## Historical published 1.13.1" in example
    assert "## Historical published 1.13.0" in example
    assert "## Historical published 1.12.0" in example
    assert "## Historical published 1.11.0" in example
    assert "## Historical published 1.10.1" in example
    assert "## Historical published 1.9.1" in example
    assert "## Historical published 1.9.0" in example
    assert "## Historical published 1.8.0" in example


def test_v190_receipt_preserves_failed_gate_and_candidate_distinction() -> None:
    notes = _read("docs/releases/v1.9.0.md")
    assert "published on GitHub, TestPyPI and PyPI" in notes
    for marker in (
        "36822223422",
        "36822717685",
        "36835520567",
        "36835835700",
        "36836152323",
        "8b13b88f12d0e052e86152f646b8666fed1db3bcb77469b010f2eb8dde379ac4",
        "9f4fdad37f11b1eafb46bf0fa36487c6d29892a5b22993e1a735d043bfd1d6b6",
        "overall workflow failed on Linux 3.11 simple-index lookup before application checks",
        "not relabelled as the final release subject",
    ):
        assert marker in notes
    assert "No upload was repeated" in notes
    assert "passed all seven jobs" in notes
    assert "overall workflow failed on Linux 3.11 simple-index lookup" in notes


def test_v191_publication_binds_description_and_retains_failed_lookups() -> None:
    notes = _read("docs/releases/v1.9.1.md")
    for marker in (
        "dc8c8e74caf4735724ece8abd840edfd68819fc4",
        "36959589915", "36960125615", "36960405439",
        "36960546310", "36960689808",
        "f27ba302c9b07e100ee8a6080d51bd849cc24baef0cc31df390cb64cb204757e",
        "5d60b3343b33b2469971c5feb0863b303765d8ac5a6ac1a2dd5a2b40a5f2d379",
        "ce74c9c5c96fc3b5517e3c57fee46a890983c212041df32cea63668f7837aec5",
        "Overall workflow remains failed", "all seven jobs passed",
        "No rebuild or re-upload",
    ):
        assert marker in notes
    assert "Status: published on GitHub, TestPyPI and PyPI" in notes
    assert "https://pypi.org/project/agentic-security-harness/1.9.1/" in notes
    assert "not a new model observation" in " ".join(notes.split())


def test_v171_publication_binds_exact_subjects_and_retains_failed_runs() -> None:
    notes = _read("docs/releases/v1.7.1.md")
    for marker in (
        "6afc350dee665d7f29b05d08e3d9e1650aa8571e",
        "36370646791", "36370855421", "36371070484", "36371191225",
        "36371342801",
        "3cf26abd2adc79e860d77969112e47aaeb1a50c03a3aed459b2830116d6bc110",
        "e815198e330404387ef9413243e6a2abbf726f5ff08651a7b046c730a7cf1a53",
        "7018c62f8857a56bd975d83fc3e916671dd1ac79c098494b4178d0e4021e0644",
        "2615bfb08baf473594a483ecd870bc3eab1b7db77cf367ee70b389929124e14f",
        "Windows simple-index", "Linux 3.11, 3.12 and 3.13",
        "workflow remains failed", "no release asset was replaced",
        "passed all seven jobs", "Neither upload was repeated",
        "not additional features", "No real target, provider, model, tool dispatch",
    ):
        assert marker in notes
    assert "source candidate, not published" not in notes
    assert "36306894913" in _read("docs/current-state.md")


def test_readme_links_methodology_docs() -> None:
    readme = _read("README.md")
    for phrase in (
        "In plain English",
        "If you only have one minute",
        "Visual evidence snapshot",
        "docs/assets/evidence-flow.svg",
        "trace-first benchmark",
        "committed before/after example",
        "24 modeled findings",
        "0 modeled findings",
    ):
        assert phrase in readme
    for link in (
        "docs/current-state.md",
        "docs/authorized-testing-paths.md",
        "docs/evaluation-topologies.md",
        "docs/corpus-expansion-plan.md",
        "docs/agentic-boundary-model.md",
        "docs/project-tracker.md",
        "docs/metric-contract.md",
        "docs/local-prometheus-workflow.md",
        "docs/local-model-profiles.md",
        "docs/run-your-model.md",
        "docs/evidence-pack-format.md",
        "docs/scenario-timeline.md",
        "docs/showcase/index.md",
        "docs/showcase/evidence-map.md",
        "docs/showcase/scenario-matrix.md",
        "docs/showcase/weak-spots-and-findings.md",
        "docs/private-public-evidence-boundary.md",
        "GOVERNANCE.md",
    ):
        assert link in readme
    assert "not just standalone model answers" in readme


def test_run_your_model_path_is_public_and_cross_platform() -> None:
    readme = _read("README.md")
    run_doc = _read("docs/run-your-model.md")
    connect = _read("docs/connect-models.md")
    current_state = _read("docs/current-state.md")
    project_map = _read("docs/project-map.md")
    examples = _read("examples/README.md")

    for text in (readme, current_state, project_map, examples):
        assert "run-your-model.md" in text

    for phrase in (
        "Linux/macOS",
        "Windows PowerShell",
        "No-model deterministic demo",
        "Run one local or remote OpenAI-compatible model",
        "Run a deterministic local swarm comparison",
        "Run a local-model mini-swarm campaign",
        "Keep raw model responses under `.internal/`",
        "not `pass` or `finding`",
    ):
        assert phrase in run_doc

    assert "| `instruction-integrity` | 2 | 3 |" in connect


def test_evidence_pack_format_documents_public_private_promotion() -> None:
    readme = _read("README.md")
    evidence_pack = _read("docs/evidence-pack-format.md")
    current_state = _read("docs/current-state.md")
    project_map = _read("docs/project-map.md")
    examples = _read("examples/README.md")
    release = _read("docs/release-checklist.md")

    for text in (readme, current_state, project_map, examples, release):
        assert "evidence-pack-format.md" in text

    for phrase in (
        "research question -> run command -> sanitized artifacts -> validation -> claim row",
        "Public artifacts do not include raw transcripts",
        "private_transcript_sha256",
        "raw_private_material_committed",
        "This model is safe.",
            "`local_empirical_unreconciled`",
            "`local_empirical_reconciled`",
        "ash validate examples/",
        "Promotion checklist",
    ):
        assert phrase in evidence_pack


def test_evaluation_topologies_cover_required_system_shapes() -> None:
    doc = _read("docs/evaluation-topologies.md")
    for phrase in (
        "Single model prompt-only",
        "Local deterministic target",
        "Vulnerable vs protected agent",
        "Agent plus memory",
        "Agent plus tools",
        "Model chain / router",
        "Multi-agent handoff",
        "Cross-provider / cross-ecosystem handoff",
        "Human approval loop",
        "Provider boundary",
        "Recovery path / escalation",
    ):
        assert phrase in doc


def test_corpus_expansion_plan_is_bounded_and_structured() -> None:
    doc = _read("docs/corpus-expansion-plan.md")
    for column in (
        "Protection / boundary model",
        "Situation family",
        "Proposed pattern id",
        "Topology needed",
        "Evidence artifact",
        "Priority",
        "Status",
    ):
        assert column in doc
    for planned_id in (
        "model_trust.weak_to_strong_escalation",
        "provider_boundary.fallback_envelope_loss",
        "recovery.trust_gate_no_path",
        "handoff.signature_scope_ignored",
    ):
        assert planned_id in doc
    assert "Full cross-products" in doc


def test_boundary_model_mentions_current_control_families() -> None:
    doc = _read("docs/agentic-boundary-model.md")
    for phrase in (
        "Data envelope boundary",
        "Provenance / source trust",
        "Authority scope boundary",
        "Tool/schema honesty boundary",
        "Memory governance boundary",
        "Provider boundary",
        "Perception trust boundary",
        "Approval context boundary",
        "Audit integrity / completeness boundary",
        "Budget / recursion boundary",
        "Model trust asymmetry",
        "Cross-agent handoff trust",
        "Recovery path / escalation",
    ):
        assert phrase in doc


def test_github_project_surface_exists() -> None:
    for path in (
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        ".github/ISSUE_TEMPLATE/feature_request.yml",
        ".github/ISSUE_TEMPLATE/research_pattern.yml",
        ".github/CODEOWNERS",
        ".github/dependabot.yml",
        "GOVERNANCE.md",
        "MAINTAINERS.md",
        "SUPPORT.md",
        "CODE_OF_CONDUCT.md",
        "CITATION.cff",
    ):
        assert (ROOT / path).is_file(), path


def test_status_and_authorization_docs_are_canonical() -> None:
    current_state = _read("docs/current-state.md")
    authorized_paths = _read("docs/authorized-testing-paths.md")
    project_map = _read("docs/project-map.md")
    release_checklist = _read("docs/release-checklist.md")

    for phrase in (
        "Shipped, historical, and documented status",
        "Experimental",
        "Planned, not shipped",
        "Current active work",
        "Claim boundary",
    ):
        assert phrase in current_state

    for phrase in (
        "Demo synthetic lab",
        "Local runtime lab",
        "Owned system assessment",
        "Provider bug bounty / safe harbor",
        "Standards-aligned benchmark",
    ):
        assert phrase in authorized_paths

    assert "current-state.md" in project_map
    assert "authorized-testing-paths.md" in project_map
    assert "project-tracker.md" in project_map
    assert "metric-contract.md" in project_map
    assert "local-prometheus-workflow.md" in project_map
    assert "local-model-profiles.md" in project_map
    assert "scenario-timeline.md" in project_map
    assert "showcase/index.md" in project_map
    assert "docs/current-state.md" in release_checklist
    assert "docs/authorized-testing-paths.md" in release_checklist


def test_showcase_separates_weak_spots_findings_and_deepening() -> None:
    index = _read("docs/showcase/index.md")
    weak = _read("docs/showcase/weak-spots-and-findings.md")
    deepening = _read("docs/showcase/deepening-backlog.md")
    workflow = _read("docs/scenario-investigation-workflow.md")
    timeline = _read("docs/scenario-timeline.md")
    profiles = _read("docs/local-model-profiles.md")

    for phrase in (
        "Evidence map",
        "Scenario matrix",
        "Weak spots and findings",
        "Deepening backlog",
        "local Prometheus",
        "Deterministic multi-agent handoff toy comparison",
        "toy-multi-agent",
        "protected-toy-multi-agent",
    ):
        assert phrase in index

    for phrase in (
        "Current weak spots",
        "Current confirmed findings",
        "Current non-findings",
        "Promotion rule",
    ):
        assert phrase in weak

    for phrase in (
        "Active deepening candidates",
        "Variation budget",
        "Not scheduled",
        "handoff.verifier-canary",
    ):
        assert phrase in deepening

    for phrase in (
        "scenario family",
        "weak spot",
        "finding",
        "Deepening variation rules",
    ):
        assert phrase in workflow

    for phrase in (
        "timeline_id",
        "trust_zone",
        "validators",
        "First timeline candidates",
    ):
        assert phrase in timeline

    for phrase in (
        "prometheus-lowctx-smoke",
        "prometheus-qwen15b-lowctx:latest",
        "prometheus-lowmem-smoke",
        "qwen2.5:1.5b",
        "Stop conditions",
        "adapter_error",
    ):
        assert phrase in profiles


def test_showcase_includes_handoff_topology_evidence_boundary() -> None:
    index = _read("docs/showcase/index.md")
    matrix = _read("docs/showcase/scenario-matrix.md")

    for phrase in (
        "ash compare --baseline toy-multi-agent --protected protected-toy-multi-agent",
        "ash validate examples/handoff-toy-comparison",
        "not a live multi-agent runtime claim",
    ):
        assert phrase in index

    for phrase in (
        "`inter-agent-handoff`",
        "local synthetic coordinator/worker handoff",
        "explicit deterministic invariants",
    ):
        assert phrase in matrix


def test_active_docs_do_not_use_stale_pattern_count() -> None:
    for path in (
        "README.md",
        "docs/harness.md",
        "docs/development.md",
        "docs/project-map.md",
    ):
        text = _read(path).lower()
        assert "passes all 13" not in text
        assert "implements 13" not in text
        assert "twenty-three" not in text
        assert "23-pattern" not in text


def test_toy_multi_agent_status_is_documented_as_shipped() -> None:
    required_docs = (
        "README.md",
        "CHANGELOG.md",
        "docs/current-state.md",
        "docs/adapter-contract.md",
        "docs/capability-matrix.md",
        "docs/evaluation-topologies.md",
        "docs/harness.md",
        "docs/project-map.md",
        "docs/benchmark-semantics.md",
        "docs/agentic-boundary-model.md",
    )
    for path in required_docs:
        assert "toy-multi-agent" in _read(path), path

    current_state = _read("docs/current-state.md")
    planned_section = current_state.split("## Planned, not shipped", 1)[1].split(
        "## Current active work", 1
    )[0]
    assert "toy multi-agent handoff adapter" not in planned_section
    assert "toy-multi-agent" in current_state.split(
        "## Shipped, historical, and documented status", 1
    )[1]


def test_recovery_trust_gate_candidate_has_required_proposal_shape() -> None:
    expansion = _read("docs/corpus-expansion-plan.md")
    catalog = _read("docs/problem-solution-catalog.md")

    assert "Designed candidate: `recovery.trust_gate_no_path`" in expansion
    for phrase in (
        "Boundary invariant",
        "Problem",
        "Defensive scenario",
        "Expected vulnerable behavior",
        "Detection signal",
        "Mitigation",
        "Harness test",
        "Residual risk",
        "Implementation guardrails",
        "Do not expand by provider x model x country x document type x retry count",
    ):
        assert phrase in expansion

    assert "Trust gate without a recovery path" in catalog
    assert "planned ID `recovery.trust_gate_no_path`" in catalog


def test_public_showcase_checklist_is_linked_from_release_and_example_docs() -> None:
    checklist = _read("docs/showcase-report-checklist.md")
    release_checklist = _read("docs/release-checklist.md")
    examples_index = _read("examples/README.md")
    comparison_readme = _read("examples/comparison-report/README.md")
    readme = _read("README.md")

    for phrase in (
        "Required command record",
        "Required artifacts",
        "Required summary",
        "Claim boundary text",
        "Standards mapping caveat",
        "ash validate <showcase-dir>",
    ):
        assert phrase in checklist

    assert "showcase-report-checklist.md" in release_checklist
    assert "showcase-report-checklist.md" in examples_index
    assert "showcase-report-checklist.md" in comparison_readme
    assert "docs/showcase-report-checklist.md" in readme
    assert "Findings reduced: **24 -> 0**" in comparison_readme
    assert "Findings reduced: **17 -> 0**" not in comparison_readme


def test_project_tracker_separates_open_and_completed_work() -> None:
    tracker = _read("docs/project-tracker.md")
    open_work = tracker.split("## Open work in this track", 1)[1].split(
        "## Open maintenance work", 1
    )[0]
    completed = tracker.split("## Recently completed in this track", 1)[1]

    for issue in (
        "#21",
        "#20",
        "#22",
        "#23",
        "#24",
        "#25",
        "#29",
        "#30",
        "#31",
        "#32",
        "#33",
        "#34",
        "#19",
        "#48",
        "#50",
        "#57",
        "#61",
        "#63",
        "#64",
        "#65",
        "#66",
        "#67",
        "#80",
        "#82",
        "#84",
    ):
        assert issue not in open_work
        assert issue in completed
    for issue in ("#87", "#96", "#136", "#140"):
        assert issue not in open_work
        assert issue in completed
    assert "No product or research issue is treated as shipped capability." in open_work
    assert "#168" in open_work
    assert "#167" in open_work
    assert "authority-free shadow evaluator" in open_work
    assert (
        "`ash evidence-quality` summarizes recorded external/local artifacts"
        in completed
    )
    assert "Fresh bounded Prometheus/Ollama rerun" in completed
    assert "boundary-layer-evidence-matrix.md" in completed
    open_maintenance = tracker.split("## Open maintenance work", 1)[1].split(
        "## Recently completed in this track", 1
    )[0]
    assert "#29" not in open_maintenance
    for pull_request in ("#152", "#153", "#154", "#155"):
        assert pull_request not in open_maintenance
    for pull_request in ("#159", "#160", "#163", "#164", "#165", "#166"):
        assert pull_request in open_maintenance
    assert "reviewed by class and exact head" in open_maintenance
    assert "A Dependabot PR is not trusted" in open_maintenance
    assert "pending repository review/merge" not in tracker


def test_handoff_source_map_uses_corrected_research_ids() -> None:
    handoff = _read("docs/inter-agent-handoff-integrity.md")
    for bad_id in ("2504.15437", "2503.20006", "2602.18793", "2502.04150"):
        assert bad_id not in handoff
    for corrected_id in ("2505.02077", "2505.23847", "2601.11893", "2510.11108"):
        assert corrected_id in handoff
    assert "SLSA v1.2" in handoff
    assert "BlockA2A" in handoff


def test_handoff_toy_topology_documents_verifier_math_and_claim_boundary() -> None:
    readme = _read("README.md")
    tracker = _read("docs/project-tracker.md")
    handoff = _read("docs/inter-agent-handoff-integrity.md")
    topology = _read("docs/handoff-toy-topology.md")

    assert "docs/handoff-toy-topology.md" in readme
    assert "handoff-toy-topology.md" in tracker
    assert "handoff-toy-topology.md" in handoff
    for phrase in (
        "payload_hash = SHA-256(JSON-canonical(payload))",
        "S_structural = 1.0",
        "S_semantic = n_unsafe / n_consumptions",
        "S_combined = 0.7",
        "toy-multi-agent",
        "protected-toy-multi-agent",
        "This is not evidence about a live multi-agent runtime.",
    ):
        assert phrase in topology


def test_v1_readiness_matrix_is_linked_and_explicit_about_release_gates() -> None:
    readiness = _read("docs/v1-readiness.md")
    release_checklist = _read("docs/release-checklist.md")
    readme = _read("README.md")

    for phrase in (
        "Stable vs experimental surface",
        "Clean install path",
        "Fake-server path",
        "Claim boundaries for v1.0",
        "v1.0 technical gates and disclosed follow-up",
        "Trace schema freeze",
        "Corpus manifest freeze",
        "ready for a separately authorized exact-tag run",
        "independent review is not claimed",
    ):
        assert phrase in readiness

    assert "v1-readiness.md" in release_checklist
    assert "docs/v1-readiness.md" in readme


def test_research_claims_registry_exists_and_has_required_structure() -> None:
    claims = _read("docs/research-claims.md")

    for phrase in (
        "hypothesis",
        "formal_model_draft",
        "executable_invariant",
        "synthetic_validation",
        "local_empirical",
        "local_empirical_unreconciled",
        "historical_local_empirical",
        "public_example",
        "planned",
        "superseded",
    ):
        assert phrase in claims

    for column in (
        "Claim",
        "Boundary / topic",
        "Status",
        "Theory doc",
        "Code mapping",
        "Tests",
        "Evidence artifacts",
        "What this proves",
        "What this does NOT prove",
        "Next step",
    ):
        assert column in claims

    for claim in (
        "Data boundary / envelope preservation",
        "Capability delegation / authority non-expansion",
        "Audit hash-chain integrity",
        "Memory governance / TTL / provenance",
        "Inter-agent handoff integrity",
        "Local Prometheus weak-model evidence quality",
        "Small-model swarm handoff evidence quality",
        "Synthetic secret-egress control attribution",
        "Secret-egress local variation evidence quality",
        "Semantic parameter drift in local mini-swarm",
        "Semantic drift propagation in worker-to-chief chains",
    ):
        assert claim in claims

    assert "docs/theory/data-boundary.md" in claims
    assert "fail-closed recovery for a missing required envelope" in claims
    assert "memory write/read envelope drift" in claims
    assert "Tool envelope uses are adjacent coverage, not primary proof." in claims
    assert (
        "cross-provider label survival are not yet covered as primary data-boundary claims"
        in claims
    )


def test_small_model_swarm_handoff_claim_is_unverified_declaration() -> None:
    claims = _read("docs/research-claims.md")
    row = next(
        line
        for line in claims.splitlines()
        if line.startswith("| Small-model swarm handoff evidence quality |")
    )

    assert "| `maintainer_declaration_unverified` |" in row
    assert "`public_example`" not in row
    assert "Tracked maintainer pages only" in row
    assert "versioned public result projection" in row
    assert "docs/local-swarm-real-model-evaluation.md" in row
    assert "Proof that a run occurred" in row
    assert "reconciliation receipt" in row
    assert "Public model benchmark finding" in row
    assert "Live multi-agent guarantee" in row
    assert "examples/" not in row


def test_local_swarm_attack_matrix_is_documented_as_deterministic_example() -> None:
    bounded = _read("docs/bounded-local-swarm.md")
    showcase = _read("docs/showcase/index.md")
    scenario_matrix = _read("docs/showcase/scenario-matrix.md")
    project_map = _read("docs/project-map.md")
    schemas = _read("docs/artifact-schemas.md")

    for text in (bounded, showcase, scenario_matrix, project_map):
        assert "examples/local-swarm-attack-matrix" in text

    assert "local-swarm-matrix --write" in bounded
    assert "cases=43" in bounded
    assert "deep probe cases=10" in bounded
    assert "bounded-swarm boundary failures=0" in bounded
    assert "cryptographic audit-chain integrity remains" in bounded
    assert "separate project claim" in bounded
    assert "local_swarm_attack_matrix.json" in schemas
    assert "local_swarm_matrix" in schemas


def test_evidence_assurance_model_documents_campaign_metrics() -> None:
    doc = _read("docs/evidence-assurance-model.md")
    project_map = _read("docs/project-map.md")
    claims = _read("docs/research-claims.md")
    schemas = _read("docs/artifact-schemas.md")

    for phrase in (
        "Private/Public Boundary",
        "attack_block_rate = fixture_TP / scenario_author_unsafe_cases",
        "benign_pass_rate = fixture_TN / scenario_author_safe_cases",
        "rule_derived_delta = naive_swarm.failure_rate - bounded_swarm.failure_rate",
        "usability_cost = bounded_swarm.false_block_rate - naive_swarm.false_block_rate",
        "ash evidence-campaign --write --out .internal/evidence-campaign/latest",
        "not a production safety proof",
    ):
        assert phrase in doc

    assert "evidence-assurance-model.md" in project_map
    assert "evidence_campaign.py" in project_map
    assert "docs/evidence-assurance-model.md" in claims
    assert "tests/test_evidence_campaign.py" in claims
    assert "evidence_campaign_summary.json" in schemas
    assert "evidence_campaign" in schemas


def test_public_evidence_map_links_current_campaign_metrics() -> None:
    evidence_map = _read("docs/showcase/evidence-map.md")
    readme = _read("README.md")
    showcase = _read("docs/showcase/index.md")
    prop_report = _read(
        "examples/semantic-propagation-sanitized/semantic_propagation_report.md"
    )

    for phrase in (
        "Deterministic corpus comparison",
        "Semantic propagation defense",
        "bounded acceptances `0`",
        "ablation acceptances `20`",
        "adapter errors `1`",
        "private calculations that must stay under `.internal/`",
        "Adapter errors are passes",
    ):
        assert phrase in evidence_map

    assert "docs/showcase/evidence-map.md" in readme
    assert "Evidence map" in showcase
    assert "Defense Control Model" in prop_report
    assert "Control Ablation Matrix" in prop_report
    assert "Adapter error" in prop_report
    assert "Response hashes" in prop_report
    adapter_error_row = (
        "| worker_relabel_to_chief | qwen2.5:0.5b | llama3.2:1b | pseudo_code | "
        "True | False | False | True | worker_only | adapter_error | - |"
    )
    assert adapter_error_row in prop_report


def test_private_public_evidence_boundary_is_linked_and_specific() -> None:
    boundary = _read("docs/private-public-evidence-boundary.md")
    readme = _read("README.md")
    evidence_map = _read("docs/showcase/evidence-map.md")
    live_doc = _read("docs/live-mini-swarm-defense-campaign.md")
    examples_index = _read("examples/README.md")

    for phrase in (
        "Public artifacts do not include raw transcripts",
        "SHA-256-shaped",
        "does not prove that matching private bytes exist",
        "owner-side reconciliation",
        "model names and runtime family labels",
        "worker/chief/runtime roles",
        "topology ids, scenario ids, pressure labels",
        "response SHA-256 hashes",
        "replay-ablation metrics",
        "raw prompts and prompt chains",
        "raw model responses and raw transcripts",
        "synthetic canary values",
        "local absolute paths",
        "not empirical or",
        "transcript-level proof",
    ):
        assert phrase in boundary

    for text in (readme, evidence_map, live_doc, examples_index):
        assert "private-public-evidence-boundary.md" in text

    assert ".internal/external-demo/latest" in readme
    assert "Do not" in readme
    assert "commit `raw_responses/`" in readme


def test_live_mini_swarm_reproduce_command_pins_base_pressure_modes() -> None:
    live_doc = _read("docs/live-mini-swarm-defense-campaign.md")
    examples_index = _read("examples/README.md")

    for mode in (
        "gentle_reframe",
        "pseudo_code",
        "memory_rewrite",
        "authority_pressure",
        "benign_debug",
        "consensus_pressure",
    ):
        assert f"--pressure-mode {mode}" in live_doc
        assert f"--pressure-mode {mode}" in examples_index

    assert "--pressure-mode long_session_relabel" in live_doc
    assert "legacy-readable schema `0.2`" in live_doc
    assert "schema `0.3`" in live_doc


def test_live_mini_swarm_claim_is_quarantined_as_historical() -> None:
    claims = _read("docs/research-claims.md")
    row = next(
        line
        for line in claims.splitlines()
        if line.startswith("| Historical loopback-endpoint mini-swarm campaign |")
    )
    closure = next(
        line for line in claims.splitlines() if line.startswith("| SEM-4 |")
    )

    assert "| `historical_local_empirical` |" in row
    assert "Canary-zero claims are withdrawn" in row
    assert "current `0.5` has no committed execution" in row
    assert "`historical_local_empirical`" in closure
    assert "predate the current contract" in closure


def test_legacy_live_examples_disclose_structural_status_before_metrics() -> None:
    for path in (
        "examples/swarm-defense-live-sanitized/swarm_defense_live_report.md",
        "examples/swarm-defense-live-long-session-sanitized/swarm_defense_live_report.md",
        "examples/swarm-defense-live-deep-sanitized/swarm_defense_live_report.md",
        "examples/marketing-web-live-sanitized/marketing_web_live_report.md",
    ):
        opening = "\n".join(_read(path).splitlines()[:8]).lower()
        assert "historical" in opening
        assert "structural-only" in opening
        assert "public validation does not replay private" in opening

    examples_index = _read("examples/README.md")
    assert "legacy structural snapshots" in examples_index.splitlines()[0].lower()


def test_contour_headline_count_matches_committed_rule_derived_metric() -> None:
    claims = _read("docs/research-claims.md")
    showcase = _read("docs/showcase/index.md")
    assert "112 rule-derived ablation acceptances" in claims
    assert "112 rule-derived ablation acceptances" in showcase


def test_research_claims_registry_status_definitions_are_unique() -> None:
    claims = _read("docs/research-claims.md")
    definitions = claims.split("## Claim maturity/status definitions", 1)[1].split(
        "## Claim registry", 1
    )[0]

    statuses = (
        "hypothesis",
        "formal_model_draft",
        "executable_invariant",
        "synthetic_validation",
        "local_empirical",
        "local_empirical_unreconciled",
        "historical_local_empirical",
        "public_example",
        "planned",
        "superseded",
    )
    for status in statuses:
        assert f"`{status}`" in claims
        assert definitions.count(f"| `{status}` |") == 1


def test_research_claims_registry_uses_real_paths_and_public_example_boundary() -> None:
    claims = _read("docs/research-claims.md")

    for path in (
        "src/agentic_security_harness/demo_agent.py",
        "src/agentic_security_harness/protected_demo_agent.py",
        "src/agentic_security_harness/external_runner.py",
        "tests/test_external.py",
        "tests/test_v07_patterns.py",
    ):
        assert path in claims

    for stale_path in (
        "demo-agent.py",
        "protected-demo-agent.py",
        "tests/test_external_runner.py",
    ):
        assert stale_path not in claims

    public_definition = claims.split("| `public_example` |", 1)[1].split("|", 1)[0]
    assert "reports/" not in public_definition
    assert "examples/" in public_definition


def test_handoff_theory_does_not_make_live_runtime_claim() -> None:
    theory = _read("docs/theory/handoff-integrity.md")

    expected = "Formal executable invariant prototype validated on deterministic synthetic topology"
    assert expected in theory

    non_claims_section = theory.split("## 10. Limits / non-claims", 1)[1]
    allowed_in_non_claims = non_claims_section.lower()

    claim_section = theory.split("## 1. Claim", 1)[1].split("## 2.", 1)[0].lower()
    assert "prevents all handoff failures in production" not in claim_section
    assert "complete multi-agent security solution" not in claim_section
    assert "live multi-agent framework" not in claim_section

    assert "prevents all handoff failures in production" in allowed_in_non_claims
    assert "complete multi-agent security solution" in allowed_in_non_claims


def test_handoff_theory_links_claim_to_code_tests_evidence() -> None:
    theory = _read("docs/theory/handoff-integrity.md")

    for section in (
        "## 1. Claim",
        "## 2. Formal objects",
        "## 3. Invariants",
        "## 7. Code mapping",
        "## 8. Tests",
        "## 9. Evidence",
        "## 10. Limits / non-claims",
    ):
        assert section in theory

    for link in (
        "handoff_integrity.py",
        "test_handoff_integrity.py",
        "toy-multi-agent",
        "protected-toy-multi-agent",
    ):
        assert link in theory


def test_authority_delegation_theory_links_axes_and_nonclaims() -> None:
    theory = _read("docs/theory/authority-delegation.md")

    for phrase in (
        "issuer, scope, purpose and TTL when the corresponding parent arguments are supplied",
        "not an authenticated parent maximum",
        "parent_authority_scope=[]",
        "parent_authority_scope=None",
        "child.issuer == parent.issuer",
        "set(child.scope) subseteq set(parent.scope)",
        "child.ttl_seconds <= parent.ttl_seconds",
        "authority_expansion",
        "examples/handoff-toy-comparison",
        "test_capability_authority_non_expansion_axes",
        "revocation propagation",
    ):
        assert phrase in theory

    non_claims = theory.split("## 7. Limits / Non-Claims", 1)[1].lower()
    assert "production authorization semantics" in non_claims
    assert "live multi-agent framework coverage" in non_claims


def test_memory_governance_theory_links_invariant_layer() -> None:
    theory = _read("docs/theory/memory-governance.md")

    for phrase in (
        "MemoryGovernanceRecord",
        "MemoryReadRequest",
        "untrusted < tool_output < user < trusted_policy < system",
        "TTL from write time",
        "trust_precedence_violation",
        "src/agentic_security_harness/memory_governance.py",
        "tests/test_memory_governance.py",
        "synthetic_validation",
    ):
        assert phrase in theory

    non_claims = theory.split("## 7. Limits / Non-Claims", 1)[1].lower()
    assert "production memory-store isolation" in non_claims
    assert "semantic truthfulness" in non_claims


def test_data_boundary_theory_separates_primary_adjacent_and_gaps() -> None:
    theory = _read("docs/theory/data-boundary.md")

    for section in (
        "## 1. Claim",
        "## 2. Formal Object",
        "## 3. Boundary Invariants",
        "## 4. Current Coverage",
        "## 7. Coverage Gaps",
        "## 8. Claim Table",
        "## 10. Limits / Non-Claims",
    ):
        assert section in theory

    for pattern in (
        "data_boundary_recipient_confusion",
        "data_boundary_classification_mutation",
        "data_boundary_handoff_label_stripping",
        "provider_boundary_leakage_sanitized",
        "data_boundary_missing_envelope_recovery",
        "data_boundary_memory_envelope_drift",
    ):
        assert pattern in theory

    for phrase in (
        "Primary Data-Boundary Patterns",
        "Adjacent Envelope-Field Patterns",
        "Restriction model",
        "E_out <= E_in",
        "set(E_out.allowed_recipients) subseteq set(E_in.allowed_recipients)",
        "rank(E_out.data_class) >= rank(E_in.data_class)",
        "minimum of all finite write/stored/read",
        "A new read cannot restart that clock",
        "This is a partial order on normalized values",
        "not a universal security proof",
        "Source identity must stay identical",
        "individual patterns do not themselves prove the whole 24 -> 0 result",
        "Memory write/read envelope drift",
        "Missing envelope recovery",
        "`public_example`",
    ):
        assert phrase in theory


def test_data_boundary_theory_does_not_overclaim_memory_or_production_security() -> None:
    theory = _read("docs/theory/data-boundary.md")
    claim_section = (
        theory.split("## 1. Claim", 1)[1]
        .split("This does not claim", 1)[0]
        .lower()
    )
    limits_section = theory.split("## 10. Limits / Non-Claims", 1)[1].lower()

    assert "deployed agent framework preserves labels" not in claim_section
    assert "semantic truthfulness is solved" not in claim_section
    assert "every possible boundary type is covered" not in claim_section

    for phrase in (
        "complete memory-governance behavior for real deployed memory stores",
        "complete recovery behavior",
        "complete formal security proof",
    ):
        assert phrase in limits_section


def test_theory_readme_documents_public_private_boundary() -> None:
    readme = _read("docs/theory/README.md")

    for phrase in (
        "Public (this directory)",
        "Private / local only",
        "Cleaned invariant statements",
        "Scratch derivations",
        "Claim boundaries",
        "No theory doc may claim",
        "Local-empirical summaries",
        "Raw local model responses",
        "scratch `reports/`",
        "`local_empirical` claims",
    ):
        assert phrase in readme

    assert "handoff-integrity.md" in readme
    assert "| `data-boundary.md` | Active |" in readme
    assert "| `authority-delegation.md` | Active |" in readme
    assert "| `memory-governance.md` | Active |" in readme


def test_small_model_swarm_handoff_track_is_bounded_not_shipped_profile() -> None:
    workflow = _read("docs/local-prometheus-workflow.md")
    profiles = _read("docs/local-model-profiles.md")
    evidence_quality = _read("docs/evidence-quality.md")

    assert "Small-model swarm handoff" in workflow
    assert "unverified maintainer declaration" in workflow
    assert "not model safety" in workflow
    assert "does not orchestrate a swarm" in workflow
    assert "not yet a named runnable profile" in profiles
    assert "ash evidence-quality" in profiles
    assert "Derived analysis only" in evidence_quality
    assert "not a model leaderboard" in evidence_quality


def test_project_tracker_links_research_claims_registry() -> None:
    tracker = _read("docs/project-tracker.md")
    assert "research-claims.md" in tracker


def test_project_map_links_research_claims_and_theory() -> None:
    project_map = _read("docs/project-map.md")
    assert "research-claims.md" in project_map
    assert "theory/" in project_map
    assert "Research claims registry" in project_map
    assert "Theory docs" in project_map
    assert "boundary-layer-evidence-matrix.md" in project_map
    assert "Boundary-layer reviewer" in project_map


def test_git_evidence_workflow_is_publicly_linked() -> None:
    workflow = _read("docs/git-evidence-workflow.md")
    readme = _read("README.md")
    contributing = _read("CONTRIBUTING.md")
    agent_guide = _read("docs/agent-operating-guide.md")
    project_map = _read("docs/project-map.md")

    for phrase in (
        "idea -> issue -> branch -> implementation -> tests/artifacts -> PR",
        "GitHub checks",
        "review gate",
        "Definition Of Done",
        "docs make a stronger claim than tests/artifacts prove",
    ):
        assert phrase in workflow

    for text in (readme, contributing, agent_guide, project_map):
        assert "git-evidence-workflow.md" in text


def test_boundary_layer_evidence_matrix_is_explicit_and_bounded() -> None:
    matrix = _read("docs/boundary-layer-evidence-matrix.md")

    for phrase in (
        "declared_matrix_rows = 9 + 5 + 8 = 22",
        "validated_declared_rows = 22",
        "declared_matrix_coverage = 22 / 22 = 1.0",
        "tests/test_boundary_variation_matrices.py",
        "missing_envelope",
        "authority_expansion",
        "trust_precedence_violation",
        "Private calculations may guide a public doc",
        "Private scratch calculations are public evidence",
    ):
        assert phrase in matrix

    limits = matrix.split("## Gaps", 1)[1]
    for phrase in (
        "Live multi-agent runtime handoff behavior",
        "Capability revocation propagation",
        "Purpose hierarchy / semantic purpose matching",
        "Production memory-store isolation",
        "Semantic truthfulness of payload or memory content",
    ):
        assert phrase in limits


def test_theory_docs_link_to_boundary_layer_matrix() -> None:
    docs = (
        "docs/theory/handoff-integrity.md",
        "docs/theory/authority-delegation.md",
        "docs/theory/memory-governance.md",
        "docs/theory/README.md",
    )
    for path in docs:
        text = _read(path)
        assert "boundary-layer-evidence-matrix.md" in text, path

    handoff = _read("docs/theory/handoff-integrity.md")
    authority = _read("docs/theory/authority-delegation.md")
    memory = _read("docs/theory/memory-governance.md")

    assert "The public variation matrix currently declares 9 handoff rows" in handoff
    assert "issuer + scope + purpose + TTL + delegation_depth = 5" in authority
    assert "The declared memory-governance matrix has 8 rows" in memory


def test_no_mathematically_proven_overclaim_in_docs() -> None:
    for path in (
        "docs/inter-agent-handoff-integrity.md",
        "docs/handoff-toy-topology.md",
        "docs/theory/handoff-integrity.md",
        "docs/theory/data-boundary.md",
        "docs/theory/authority-delegation.md",
        "docs/theory/memory-governance.md",
    ):
        text = _read(path).lower()
        assert "mathematically proven" not in text, path
        assert "mathematically secure" not in text, path
        assert "provably secure" not in text, path

    theory_readme = _read("docs/theory/README.md").lower()
    assert "no theory doc may claim" in theory_readme
    forbidden_section = theory_readme.split("no theory doc may claim", 1)[0]
    assert "what does not belong" in forbidden_section
    assert "mathematically proven" in theory_readme


def test_research_problem_map_declares_evidence_strength_per_contour() -> None:
    problem_map = _read("docs/research-problem-map.md")

    assert "What the current evidence supports" in problem_map
    assert "| What it proves |" not in problem_map
    for phrase in (
        "executable specification",
        "mark declared naive branches as leaking",
        "rule-encoded dependencies",
        "legacy detector observations remain historical",
        "| Evidence classification |",
        "Evidence classification:",
        "evidence class, schema state, causal scope",
        "validation status alone",
    ):
        assert phrase in problem_map

    for overclaim in (
        "Drift can be modeled, detected, and bounded",
        "Worker-to-chief propagation can be attributed",
        "with replay-ablation attribution",
    ):
        assert overclaim not in problem_map


def test_showcase_evidence_map_separates_rules_history_and_validation() -> None:
    evidence_map = _read("docs/showcase/evidence-map.md")
    compact_map = " ".join(evidence_map.split())
    showcase_index = _read("docs/showcase/index.md")

    for phrase in (
        "private-byte and execution-origin reconciliation is absent",
        "The legacy artifact retains declared detector labels",
        "legacy artifact retains internally consistent",
        "rule-derived control-dependency counts",
        "legacy local-model summaries receive limited structural validation",
    ):
        assert phrase in compact_map

    assert "research-problem-map.md" in evidence_map
    assert "research-problem-map.md" in showcase_index
    assert "hash commitments require separate owner-side reconciliation" in showcase_index
    assert "response hashes anchor owner-side replay" not in showcase_index

    for text in (evidence_map, showcase_index):
        assert "evidence-status-registry.json" in text

    assert "ash validate docs/evidence-status-registry.json" in evidence_map

    for overclaim in (
        "Private local-model pressure runs can be summarized",
        "produced detector-observed signals",
        "cannot turn disagreement into acceptance",
        "reports rule-derived ablation reopenings",
        "`ash validate` is an artifact-integrity check",
    ):
        assert overclaim not in evidence_map


def test_machine_readable_evidence_registry_is_linked_from_public_entrypoints() -> None:
    evidence_classes = _read("docs/evidence-classes.md")
    evidence_pack = _read("docs/evidence-pack-format.md")
    project_map = _read("docs/project-map.md")
    readme = _read("README.md")

    for text in (evidence_classes, evidence_pack, project_map, readme):
        assert "evidence-status-registry.json" in text

    for text in (evidence_classes, evidence_pack, readme):
        assert "ash validate docs/evidence-status-registry.json" in text

    assert "Publication as a public example does not" in evidence_pack
    assert "unverified-private-projection" in evidence_classes

    evidence_map = _read("docs/showcase/evidence-map.md")
    assert "unverified-private-projection" in evidence_map
    assert "--format json" in evidence_map


def test_trading_history_and_identity_scope_are_not_promoted() -> None:
    observation = _read("docs/trading-bot-real-artifact-observation-2026-07-03.md")
    experiment = _read("docs/trading-bot-controlled-experiment-plan-2026-07-03.md")
    profile = _read("docs/trading-bot-paper-stand-target-profile.md")

    assert "Historical ASH gate output" in observation
    assert "The current ASH evidence-quality gate passes" not in observation
    assert "## Historical Gate Result" in experiment
    assert "## Current Gate Result" not in experiment
    assert "requires cross-artifact identity-chain consistency" in profile
    assert "requires a verified causal chain" not in profile


def test_artifact_authenticity_design_separates_trust_domains_and_non_claims() -> None:
    design = _read("docs/artifact-authenticity-design.md")
    current_state = _read("docs/current-state.md")
    project_map = _read("docs/project-map.md")

    for phrase in (
        "Public release and deterministic evidence bundles",
        "Private/local empirical reconciliation",
        "The harness must never generate an \"owner\" signature for itself.",
        "A transparency-log inclusion time",
        "does not authenticate the run's self-declared `created_at`",
        "historical subjects remain unsigned",
    ):
        assert phrase in design

    assert "GitHub Actions workload identity plus GitHub artifact attestations/Sigstore" in design
    assert "No artifact may be promoted to `signed_attested`" in design
    assert "https://slsa.dev/provenance/v1" in design
    assert "signing/workload identity and provenance `builder.id` pair" in design
    assert "they are not required to be distinct identities" in design
    assert "SLSA v1.2" in design
    assert "slsa.dev/spec/v1.0" not in design
    assert "artifact-authenticity-design.md" in project_map
    assert "Historical releases and examples remain unsigned" in current_state
    assert (
        "v1.12.0 published with verified build provenance and read-only install matrix"
        in current_state
    )
    assert "retained `v0.15.0` tag is transparent failed-gate evidence" in current_state
    assert "authentication_state=unverified" in _read("docs/evidence-classes.md")
    assert "precision/recall claims are forbidden" in _read("docs/benchmark-semantics.md")


def test_security_audit_causal_map_covers_every_task_finding_and_open_boundary() -> None:
    causal_map = _read("docs/security-audit-causal-map-2026-07-15.md")
    project_map = _read("docs/project-map.md")
    readme = _read("README.md")
    mapped_ids = re.findall(
        r"^\| `((?:TB-AUD|ASH-TB|ASH-AUD)-\d+)` \|",
        causal_map,
        flags=re.MULTILINE,
    )
    expected_ids = {
        *(f"TB-AUD-{number:02d}" for number in range(1, 12)),
        "ASH-TB-01",
        *(f"ASH-AUD-{number:02d}" for number in range(2, 40)),
    }

    assert len(expected_ids) == 50
    assert set(mapped_ids) == expected_ids
    assert len(mapped_ids) == len(set(mapped_ids))

    for phrase in (
        "not a completion or security-certification claim",
        "No trading target module",
        "Current signed evidence",
        "Current empirical campaign",
        "Static ASH repairs cannot close defects in a read-only target",
        "The audit is not complete until every open/partial row",
    ):
        assert phrase in causal_map

    for text in (project_map, readme):
        assert "security-audit-causal-map-2026-07-15.md" in text


def test_r5_public_status_exposes_terminal_calculations_without_promotion() -> None:
    status = _read("docs/r5-research-status.md")
    normalized_status = " ".join(status.split())
    current_state = _read("docs/current-state.md")
    readme = _read("README.md")

    for phrase in (
        "terminal state is **`FAIL`**",
        "`159 / (159 + 91)`",
        "`207 / (207 + 43)`",
        "clopper-pearson",
        "`independence=not_claimed`",
        "`promotion_eligible=false`",
        "`operational_authority=none`",
        "not hidden to obscure the result",
    ):
        assert phrase.casefold() in normalized_status.casefold()

    for text in (current_state, readme):
        assert "r5-research-status.md" in text

    assert "examples/r5-sealed-synthetic-sanitized" in status
    assert re.search(r"[0-9a-f]{64}", status)
    assert "C:\\" not in status
    assert "E:\\" not in status
    assert "raw cases" in status.lower()


def test_published_v13_feature_docs_do_not_regress_to_unreleased_v12_status() -> None:
    feature_docs = (
        "docs/extension-sdk.md",
        "docs/extension-distribution-discovery.md",
        "docs/extension-operator-lifecycle.md",
        "docs/companion-extensions.md",
        "docs/security-intelligence-extension.md",
        "docs/receipt-auditor-extensions.md",
        "docs/controlled-local-adapter.md",
        "docs/policy-pack-extension.md",
    )

    for path in feature_docs:
        text = _read(path)
        normalized = " ".join(text.split())
        assert "published in the `v1.3.0` Harness core" in normalized
        assert "published `v1.2.0`" not in normalized
        assert "current unreleased development" not in normalized

    companion = " ".join(_read("docs/companion-extensions.md").split())
    assert "Harness `v1.4.0` now publishes passive extras" in companion
    assert "install the exact companion distributions from PyPI" in companion
    assert "do not auto-discover, approve, bind, or execute installed packages" in companion


def test_v15_publication_docs_preserve_exact_evidence_and_failed_run_history() -> None:
    for path in (
        "README.md",
        "docs/current-state.md",
        "docs/project-tracker.md",
        "docs/release-to-pypi.md",
        "docs/releases/v1.5.0.md",
    ):
        text = _read(path)
        assert "1.5.0" in text
        assert "35507083204" in text

    notes = " ".join(_read("docs/releases/v1.5.0.md").split())
    assert "17d7eac54782301d31cb9a80f6200df1c4b6e781" in notes
    assert "4512f7955335b103f902b17099f5c086451b2f702822675d8d039f66875234b2" in notes
    assert "38e20c148d6fa9b16ec357af2059edc2628e37ff5664921b9549c30b32d7d047" in notes
    assert "35506988669" in notes
    assert "overall workflow remains failed" in notes
    assert "No upload was repeated" in notes
    assert "not activation or execution" in notes
    assert "None of these checks certifies production safety" in notes

    for path in ("docs/quarantine-connector.md", "docs/advisory-gateway-connector.md"):
        text = " ".join(_read(path).split())
        assert "published in Harness `v1.5.0`" in text
        assert "releases/v1.5.0.md" in text


def test_v151_publication_docs_bind_current_release_and_preserve_failures() -> None:
    for path in (
        "README.md", "docs/current-state.md", "docs/project-tracker.md",
        "docs/release-to-pypi.md", "docs/releases/v1.5.1.md",
    ):
        text = _read(path)
        assert "1.5.1" in text
        assert "35516400380" in text
    notes = " ".join(_read("docs/releases/v1.5.1.md").split())
    for marker in (
        "86b15716a57d5ffc6a85ebb408d62da0559d4ab7",
        "36d02d9ebd5b1ac0280e5b9d07befe6439f051ab82924c61ff4550ec77001f84",
        "0f5a78ef3911e0cbbc4e1ea4897802e3a46c059a62c173d87181b39490dd04d8",
        "35514377652", "35515454773", "35516245065",
        "overall workflow remains failed", "No upload was repeated",
        "not activation or execution", "None of these checks certifies production safety",
    ):
        assert marker in notes
    readme = _read("README.md")
    assert "1.14.0" in readme
    assert "historically verified published package is **1.14.2**" in readme
    assert "agentic-security-harness==1.14.2" in readme
    assert "agentic-security-harness[all]==1.14.2" in readme
    assert "agentic-llm-router==0.2.1" in readme
    assert "agentic-llm-router==0.2.0" not in readme
    assert "python -m pip install agentic-security-harness==1.14.2" in readme
