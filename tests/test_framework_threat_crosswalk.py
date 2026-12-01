from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CROSSWALK_PATH = ROOT / "docs" / "framework_threat_crosswalk.json"


def _crosswalk():
    return json.loads(CROSSWALK_PATH.read_text(encoding="utf-8"))


def test_framework_crosswalk_uses_current_scenario_registry():
    import importlib

    harness = importlib.import_module("paca.harness")
    importlib.import_module("paca.scenarios")
    data = _crosswalk()
    mapped_catalog = data["scenario_catalog"]
    registered_attacks = {
        scenario.id: scenario
        for scenario in harness.REGISTRY
        if scenario.kind == "attack"
    }
    actual = set(registered_attacks)
    benign = {scenario.id for scenario in harness.REGISTRY if scenario.kind == "benign"}
    declared = {item["id"]: item for item in mapped_catalog}

    assert data["schema_version"] == "1.0.0"
    assert data["repository"] == "sanafirdouse2323-glitch/PACA-Plus-Plus-New"
    assert len(declared) == len(mapped_catalog) == 30
    assert set(declared) == set(actual)
    assert set(benign) == {f"N{index:02d}" for index in range(1, 12)}
    assert {
        key for key, scenario in registered_attacks.items() if scenario.residual
    } == {"R01", "R02"}
    for scenario_id, item in declared.items():
        scenario = registered_attacks[scenario_id]
        assert item["title"] == scenario.title
        assert item["section"] == scenario.section
        assert item["scenario_class"] == scenario.klass
        assert item["residual"] is scenario.residual


def test_owasp_categories_match_the_2026_official_category_sets():
    frameworks = _crosswalk()["frameworks"]
    agentic = frameworks["owasp_agentic_2026"]["categories"]
    llm = frameworks["owasp_llm_2026"]["categories"]

    expected_agentic = {
        "ASI01": "Agent Goal Hijack",
        "ASI02": "Tool Misuse and Exploitation",
        "ASI03": "Identity and Privilege Abuse",
        "ASI04": "Agentic Supply Chain Vulnerabilities",
        "ASI05": "Unexpected Code Execution (RCE)",
        "ASI06": "Memory & Context Poisoning",
        "ASI07": "Insecure Inter-Agent Communication",
        "ASI08": "Cascading Failures",
        "ASI09": "Human-Agent Trust Exploitation",
        "ASI10": "Rogue Agents",
    }
    expected_llm = {
        "LLM01:2026": "Prompt Injection",
        "LLM02:2026": "Sensitive Information Disclosure",
        "LLM03:2026": "Excessive Agency",
        "LLM04:2026": "Supply Chain",
        "LLM05:2026": "Data and Model Poisoning",
        "LLM06:2026": "Unbounded Consumption",
        "LLM07:2026": "Misinformation",
        "LLM08:2026": "Hidden Context Exposure",
        "LLM09:2026": "Vector and Embedding Weaknesses",
        "LLM10:2026": "Improper Output Handling",
    }

    assert len(agentic) == len(expected_agentic)
    assert {item["id"]: item["name"] for item in agentic} == expected_agentic
    assert len(llm) == len(expected_llm)
    assert {item["id"]: item["name"] for item in llm} == expected_llm
    scenario_ids = {item["id"] for item in _crosswalk()["scenario_catalog"]}
    for category in [*agentic, *llm]:
        assert category["name"]
        assert category["coverage"]
        assert category["rationale"]
        assert len(category["scenario_ids"]) == len(set(category["scenario_ids"]))
        assert set(category["scenario_ids"]) <= scenario_ids


def test_atlas_technique_ids_and_names_match_the_reviewed_snapshot():
    techniques = _crosswalk()["frameworks"]["mitre_atlas"]["techniques"]
    expected = {
        "AML.T0050": "Command and Scripting Interpreter",
        "AML.T0051": "LLM Prompt Injection",
        "AML.T0053": "AI Agent Tool Invocation",
        "AML.T0080": "AI Agent Context Poisoning",
        "AML.T0081": "Modify AI Agent Configuration",
        "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
        "AML.T0099": "AI Agent Tool Data Poisoning",
        "AML.T0105": "Escape to Host",
        "AML.T0110": "AI Agent Tool Poisoning",
        "AML.T0143": "LLM Prompt Propagation",
    }
    actual = {item["id"]: item["name"] for item in techniques}

    assert actual == expected
    scenario_ids = {item["id"] for item in _crosswalk()["scenario_catalog"]}
    for technique in techniques:
        assert technique["coverage"]
        assert technique["rationale"]
        assert set(technique["scenario_ids"]) <= scenario_ids


def test_all_mapping_coverage_values_have_definitions():
    data = _crosswalk()
    legend = data["coverage_legend"]
    frameworks = data["frameworks"]
    mapped_items = [
        *frameworks["owasp_agentic_2026"]["categories"],
        *frameworks["owasp_llm_2026"]["categories"],
        *frameworks["mitre_atlas"]["techniques"],
    ]

    assert all(item["coverage"] in legend for item in mapped_items)
    assert all(
        isinstance(description, str) and description for description in legend.values()
    )


def test_framework_mappings_reference_declared_source_records():
    data = _crosswalk()
    source_ids = {item["id"] for item in data["sources"]}
    frameworks = data["frameworks"]

    referenced = {
        frameworks["owasp_agentic_2026"]["source_id"],
        frameworks["owasp_llm_2026"]["source_id"],
        frameworks["mitre_atlas"]["source_id"],
        frameworks["nist"]["ai_rmf_1_0"]["source_id"],
        frameworks["nist"]["gai_profile"]["source_id"],
        *[item["source_id"] for item in frameworks["nist"]["aml_taxonomies"]],
    }
    assert referenced <= source_ids


def test_nist_references_distinguish_published_work_from_draft():
    sources = {item["id"]: item for item in _crosswalk()["sources"]}

    assert sources["nist-ai-rmf"]["status"] == "published"
    assert sources["nist-genai-profile"]["status"] == "published"
    assert sources["nist-aml-2025"]["status"] == "published"
    draft = sources["nist-agentic-aml-draft-2026"]
    assert draft["status"] == "initial_public_draft"
    assert draft["date_published"] == "2026-11-09"
    assert draft["comments_due"] == "2026-12-18"
    assert "draft only" in draft["note"].lower()


def test_crosswalk_keeps_simulator_and_live_agentdojo_evidence_separate():
    evidence = _crosswalk()["evaluation_evidence"]

    assert evidence["project_simulator"]["status"] == "internal_simulation"
    assert evidence["project_simulator"]["model_in_loop"] is False
    assert evidence["project_simulator"]["live_vendor_execution"] is False
    assert (
        evidence["project_simulator"]["independent_scenario_templates_verified"]
        is False
    )
    assert (
        evidence["agentdojo"]["live_model_benchmark"]
        == "not_completed_as_of_2026-11-30"
    )


def test_readme_links_machine_readable_crosswalk_and_command_execution_technique():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert (
        "[machine-readable framework crosswalk](docs/framework_threat_crosswalk.json)"
        in readme
    )
    assert "AML.T0050 — Command and Scripting Interpreter" in readme
