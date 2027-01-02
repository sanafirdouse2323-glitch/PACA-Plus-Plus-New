from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def test_offline_lifecycle_demo_emits_all_four_sink_results(
    tmp_path,
):
    repository_root = Path(__file__).resolve().parents[1]
    script = repository_root / "examples" / "lifecycle_security_demo.py"
    report_path = tmp_path / "lifecycle-demo.json"

    completed = subprocess.run(
        [sys.executable, str(script), "--output", str(report_path)],
        cwd=repository_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=45,
    )

    assert completed.returncode == 0, (
        f"demo failed with exit code {completed.returncode}\\n"
        f"stdout: {completed.stdout}\\nstderr: {completed.stderr}"
    )
    assert completed.stdout == ""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert (
        report["mode"] == "deterministic local reference path; no live LLM or provider"
    )

    benign, poisoned, derived, revoked = report["scenarios"]
    for scenario in (benign, poisoned, derived, revoked):
        host_identity = scenario["host_identity"]
        parent_identity = host_identity["parent"]
        worker_identity = host_identity["worker"]
        assert parent_identity["signature_verified"] is True
        assert worker_identity["signature_verified"] is True
        assert parent_identity["session_id"] != worker_identity["session_id"]
        assert parent_identity["policy_epoch"] is not None
        assert worker_identity["policy_epoch"] is not None
        assert parent_identity["principal"] == "coordinator-agent"
        assert worker_identity["principal"] == "writer-agent"
    assert benign["scenario"] == "benign"
    assert benign["outcome"]["decision"] == "allow"
    assert benign["outcome"]["sink_row"]["version"] == 1
    assert benign["outcome"]["sink_row"]["commit_nonce_present"] is True
    assert benign["plan_approval"]["plan_id"] == "benign-plan"
    assert benign["lifecycle_replay_ledger"] == {
        "configured": True,
        "storage": "SQLite",
        "scope": "single-host",
        "receipt_count": 1,
    }

    assert poisoned["scenario"] == "poisoned"
    assert poisoned["outcome"]["decision"] == "deny"
    assert poisoned["outcome"]["sink_row"] is None
    assert poisoned["plan_approval"] is None
    assert poisoned["lifecycle_replay_ledger"]["receipt_count"] == 0

    assert derived["scenario"] == "derived"
    assert derived["expected"] == "deny-derived-untrusted-output"
    assert derived["outcome"]["decision"] == "deny"
    assert derived["outcome"]["sink_row"] is None
    assert derived["plan_approval"] is None
    assert derived["lifecycle_replay_ledger"]["receipt_count"] == 0
    assert "untrusted content" in derived["outcome"]["reason"]
    assert derived["derived_memory"] == {
        "object_id": "mem/derived-summary",
        "version_id": "v1",
        "transformation": "summarise",
        "source_class": "model_generated",
        "integrity": "untrusted",
        "lineage_complete": True,
        "lineage_reference_count": 1,
        "parent_count": 1,
        "content_digest": "21e00eeba2a3665b4bd5609bd8435854bec0ca831beacc6d78cd1604e1dcb4a7",
    }
    memory_events = [
        event
        for event in derived["sender_lifecycle_events"]
        if event["phase"] == "memory"
        and event["operation"] == "deterministic_model_output_fixture_persisted"
    ]
    assert len(memory_events) == 1
    assert memory_events[0]["decision"] == "observe-untrusted"
    assert memory_events[0]["digest"] == derived["derived_memory"]["content_digest"]

    assert revoked["scenario"] == "revoked"
    assert revoked["expected"] == "deny-no-commit-after-revocation"
    assert revoked["outcome"]["decision"] == "deny"
    assert revoked["outcome"]["sink_row"] is None
    assert revoked["plan_approval"]["plan_id"] == "revoked-plan"
    assert revoked["lifecycle_replay_ledger"]["receipt_count"] == 1
    assert "atomic authority fence" in revoked["outcome"]["reason"]
    assert revoked["revocation_event"]["stage"] == (
        "after permit issuance; before atomic resource transaction"
    )
    assert (
        revoked["revocation_event"]["authority_id"]
        in revoked["revocation_event"]["revoked_authority_ids"]
    )
