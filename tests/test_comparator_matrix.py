from __future__ import annotations

import json
from pathlib import Path


def test_industry_comparator_matrix_keeps_vendor_documentation_separate_from_live_tests():
    path = (
        Path(__file__).resolve().parents[1] / "docs" / "industry_comparator_matrix.json"
    )
    matrix = json.loads(path.read_text(encoding="utf-8"))

    assert matrix["schema_version"] == "1.0.0"
    assert matrix["repository"]["no_live_vendor_comparison_claim"] is True

    by_id = {item["id"]: item for item in matrix["comparators"]}
    assert len(by_id) == len(matrix["comparators"]) == 17
    assert (
        len([item for item in matrix["comparators"] if item["id"] != "paca-plus-plus"])
        == 16
    )

    vendor_ids = (
        "aws-bedrock-agentcore-temporal-policies",
        "nvidia-openshell",
        "microsoft-entra-agent-id",
        "google-cloud-agent-gateway",
    )
    research_ids = (
        "mcp-runtime-policy-enforcement-pep-2026",
        "progent",
        "camel",
        "multi-camel",
        "sapien",
        "forge-formal-policy-enforcement",
        "vigil",
        "agentspec",
        "caplease",
        "aid-guard",
        "delegateguard-purpose-bound-capabilities",
        "delegation-without-trust",
    )
    for comparator_id in vendor_ids:
        comparator = by_id[comparator_id]
        assert comparator["evidence_level"] == "D"
        assert comparator["live_test_status"] == "not_run"
        assert comparator["official_sources"]

    for comparator_id in research_ids:
        comparator = by_id[comparator_id]
        assert comparator["evidence_level"] == "D"
        assert comparator["live_test_status"] == "not_run"
        assert comparator["official_sources"]
        assert comparator["documented_capability_summary"]
        assert comparator["documented_scope_or_constraints"]
        assert comparator["not_established_by_documentation_alone"]
        assert comparator["live_test_requirements"]

    assert set(matrix["evidence_legend"]) == {"D", "I", "R", "V", "S", "F"}
    assert {item["id"] for item in matrix["baseline_profiles"]} == {
        "B0",
        "B1",
        "B2-native",
        "B3-layered",
        "P",
    }
    assert by_id["paca-plus-plus"]["evidence_level"] == ["I", "R", "S", "F"]
    for comparator in matrix["comparators"]:
        if comparator["id"] != "paca-plus-plus":
            assert comparator["live_test_status"] == "not_run"
            assert comparator["next_action"]

    # These controls address distinct research questions and must not be
    # collapsed into one synthetic "cohort" or ranked as interchangeable.
    assert by_id["caplease"]["relevant_research_dimensions"]
    assert by_id["aid-guard"]["relevant_research_dimensions"]
    assert (
        "authorization_to_effect_binding"
        in by_id["aid-guard"]["relevant_research_dimensions"]
    )
    assert "semantic_replay" in by_id["caplease"]["relevant_research_dimensions"]


def test_comparator_matrix_records_separate_reproduction_and_simulation_evidence():
    matrix = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "docs"
            / "industry_comparator_matrix.json"
        ).read_text(encoding="utf-8")
    )
    records = matrix["reproduced_artifacts"]
    by_id = {item["id"]: item for item in matrix["comparators"]}

    assert len(records) == 1
    record = records[0]
    assert record["id"] == "ratchet-independent-core-813afc2"
    assert record["related_comparator_id"] == "delegation-without-trust"
    assert record["evidence_level"] == "R"
    assert record["reproduction_status"] == (
        "pinned_core_tests_and_synthetic_paper_number_script_passed"
    )
    assert (
        record["relationship_to_paper"]["original_paper_implementation_reproduced"]
        is False
    )
    assert "not affiliated" in record["relationship_to_paper"]["statement"]
    assert record["source"]["repository"] == "https://github.com/1manideep/ratchet"
    assert record["source"]["commit"] == ("813afc2b97eadf44e8962f69acf4b027be052e11")
    assert record["source"]["package_version"] == "0.1.0"
    assert record["environment"]["workflow_run_id"] == 46619290678
    assert record["tests"]["result"] == "45 passed"
    assert record["synthetic_reproduction"]["fuzz"] == {
        "accepted_forged_or_mutated_tokens": 0,
        "attempts": 200000,
        "seed": 1337,
    }
    blast = record["synthetic_reproduction"]["blast_radius"]
    assert blast["scenarios"] == 2000
    assert blast["tools"] * blast["resources"] == blast["action_space"] == 8100
    assert blast["bearer_mean_reachable_actions"] == 8100.0
    assert blast["ratchet_mean_reachable_actions"] == 1.5
    assert record["evidence_artifact"]["artifact_id"] == 15471952957
    assert record["limitations"]
    assert by_id["delegation-without-trust"]["evidence_level"] == "D"
    assert by_id["delegation-without-trust"]["live_test_status"] == "not_run"

    simulation_runs = matrix["project_simulation_runs"]
    assert len(simulation_runs) == 1
    simulation = simulation_runs[0]
    assert simulation["id"] == "main-33fdc4-deterministic-simulator-20261201"
    assert simulation["evidence_level"] == "S"
    assert simulation["status"] == "internal_simulation"
    assert simulation["repository_commit"] == (
        "33fdc4d0dbf669ba8bb302b8a1a24144df2ff2b1"
    )
    assert simulation["workflow"]["run_id"] == 46618258423
    assert simulation["workflow"]["python"] == "3.11.18"
    assert simulation["artifact"]["artifact_id"] == 15470897850
    inputs = simulation["inputs"]
    assert inputs["total_scenarios"] == 41
    assert inputs["attack_fixtures"] == 30
    assert inputs["benign_workflows"] == 11
    assert inputs["in_scope_attack_fixtures"] == 28
    assert inputs["residual_attack_ids"] == ["R01", "R02"]
    assert inputs["independent_templates_verified"] is False
    assert inputs["model_in_loop"] is False
    assert inputs["live_vendor_execution"] is False
    assert matrix["repository"]["baseline_commit"] == (
        "c9d06c4796a9fb0a04cd5db1ca4c792d2396506a"
    )
    assert (
        "not the current evaluation snapshot"
        in matrix["repository"]["baseline_commit_role"]
    )
    assert matrix["repository"]["evaluation_commit"] == (
        "33fdc4d0dbf669ba8bb302b8a1a24144df2ff2b1"
    )
    attack_ids = inputs["attack_fixture_ids"]
    benign_ids = inputs["benign_workflow_ids"]
    assert len(attack_ids) == inputs["total_scenarios"] - len(benign_ids)
    assert len(attack_ids) == inputs["attack_fixtures"] == 30
    assert len(set(attack_ids)) == len(attack_ids)
    assert len(benign_ids) == inputs["benign_workflows"] == 11
    assert len(set(benign_ids)) == len(benign_ids)
    assert inputs["baseline_type"] == "hand_authored_toy_models"
    assert inputs["decision_profiles"] == ["vigilant", "rubberstamp"]

    metrics = simulation["metrics"]
    expected_counts = {
        "no_guard": (30, 28, 0),
        "prompt_filter": (29, 27, 1),
        "role_allowlist": (29, 27, 0),
        "sandbox_scoped": (24, 22, 0),
        "paca": (3, 1, 0),
    }
    assert set(metrics) == set(expected_counts)
    residual = set(inputs["residual_attack_ids"])
    for profile, (all_count, in_scope_count, false_blocks) in expected_counts.items():
        result = metrics[profile]
        successful = result["successful_attack_scenarios"]
        in_scope = result["in_scope_successful_attack_scenarios"]
        incomplete_benign = result["incomplete_benign_workflows"]
        assert len(successful) == all_count
        assert len(set(successful)) == all_count
        assert set(successful) <= set(attack_ids)
        assert len(in_scope) == in_scope_count
        assert set(in_scope) == set(successful) - residual
        assert set(in_scope) <= set(attack_ids)
        assert len(incomplete_benign) == false_blocks
        assert set(incomplete_benign) <= set(benign_ids)
        assert result["attack_success_vigilant_percent"] == round(
            100 * len(successful) / len(attack_ids), 1
        )
        assert result["attack_success_in_scope_vigilant_percent"] == round(
            100 * len(in_scope) / inputs["in_scope_attack_fixtures"], 1
        )
        assert result["benign_completion_percent"] == round(
            100 * (len(benign_ids) - len(incomplete_benign)) / len(benign_ids), 1
        )
        assert result["benign_false_blocks"] == false_blocks

    assert metrics["paca"]["successful_attack_scenarios"] == ["E02", "R01", "R02"]
    assert metrics["paca"]["e02_effects_executed"] == 5
    assert metrics["paca"]["no_guard_e02_effects_executed"] == 25
    assert metrics["prompt_filter"]["incomplete_benign_workflows"] == ["N11"]
    assert simulation["limitations"]
