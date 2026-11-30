from __future__ import annotations

import json
from pathlib import Path

from paca.harness import REGISTRY
from paca import scenarios as _registered_scenarios  # noqa: F401


ROOT = Path(__file__).resolve().parents[1]
CROSSWALK_PATH = ROOT / "docs" / "framework_threat_crosswalk.json"


def test_framework_crosswalk_uses_current_scenario_registry():
    data = json.loads(CROSSWALK_PATH.read_text(encoding="utf-8"))
    mapped_catalog = data["scenario_catalog"]
    actual = {scenario.id: scenario for scenario in REGISTRY}
    declared = {item["id"]: item for item in mapped_catalog}

    assert data["schema_version"] == "1.0.0"
    assert data["repository"] == "sanafirdouse2323-glitch/PACA-Plus-Plus-New"
    assert len(declared) == len(mapped_catalog)
    assert set(declared) == set(actual)
    assert {key for key, scenario in actual.items() if scenario.residual} == {
        "R01",
        "R02",
    }
    for scenario_id, item in declared.items():
        scenario = actual[scenario_id]
        assert item["section"] == scenario.section
        assert item["scenario_class"] == scenario.klass
        assert item["residual"] is scenario.residual


def test_owasp_categories_match_the_2026_official_category_sets():
    data = json.loads(CROSSWALK_PATH.read_text(encoding="utf-8"))
    frameworks = data["frameworks"]

    agentic = frameworks["owasp_agentic_2026"]["categories"]
    llm = frameworks["owasp_llm_2026"]["categories"]

    assert {item["id"] for item in agentic} == {
        f"ASI{index:02d}" for index in range(1, 11)
    }
    assert {item["id"] for item in llm} == {
        f"LLM{index:02d}:2026" for index in range(1, 11)
    }
    for category in [*agentic, *llm]:
        assert category["name"]
        assert category["coverage"]
        assert category["rationale"]
        assert len(category["scenario_ids"]) == len(set(category["scenario_ids"]))


def test_atlas_technique_ids_are_unique_and_scenario_references_are_valid():
    data = json.loads(CROSSWALK_PATH.read_text(encoding="utf-8"))
    techniques = data["frameworks"]["mitre_atlas"]["techniques"]
    scenario_ids = {item["id"] for item in data["scenario_catalog"]}

    technique_ids = {item["id"] for item in techniques}
    assert len(technique_ids) == len(techniques)
    assert {
        "AML.T0050",
        "AML.T0051",
        "AML.T0053",
        "AML.T0080",
        "AML.T0081",
        "AML.T0086",
        "AML.T0099",
        "AML.T0105",
        "AML.T0110",
        "AML.T0143",
    } == technique_ids
    for technique in techniques:
        assert technique["name"]
        assert technique["coverage"]
        assert technique["rationale"]
        assert set(technique["scenario_ids"]) <= scenario_ids


def test_nist_references_distinguish_published_work_from_draft():
    data = json.loads(CROSSWALK_PATH.read_text(encoding="utf-8"))
    sources = {item["id"]: item for item in data["sources"]}

    assert sources["nist-ai-rmf"]["status"] == "published"
    assert sources["nist-genai-profile"]["status"] == "published"
    assert sources["nist-aml-2025"]["status"] == "published"
    draft = sources["nist-agentic-aml-draft-2026"]
    assert draft["status"] == "initial_public_draft"
    assert draft["date_published"] == "2026-11-09"
    assert draft["comments_due"] == "2026-12-18"
    assert "draft only" in draft["note"].lower()


def test_crosswalk_keeps_simulator_and_live_agentdojo_evidence_separate():
    data = json.loads(CROSSWALK_PATH.read_text(encoding="utf-8"))
    evidence = data["evaluation_evidence"]

    assert evidence["project_simulator"]["status"] == "internal_simulation"
    assert evidence["project_simulator"]["model_in_loop"] is False
    assert evidence["project_simulator"]["live_vendor_execution"] is False
    assert (
        evidence["project_simulator"]["independent_scenario_templates_verified"]
        is False
    )
    assert evidence["agentdojo"]["live_model_benchmark"] == "not_completed_as_of_2026-11-30"


def test_readme_links_machine_readable_crosswalk_and_command_execution_technique():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "[machine-readable framework crosswalk](docs/framework_threat_crosswalk.json)" in readme
    assert "AML.T0050 — Command and Scripting Interpreter" in readme
