from __future__ import annotations

import hashlib
import json

import pytest

from paca.filesystem_journal import (
    filesystem_receipt_matches,
    parse_filesystem_journal,
)
from paca.resource_commit import ResourceCommitDenied


def _valid_record() -> dict[str, object]:
    operation_id = "a" * 32
    task_id = "task-1"
    task_namespace = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
    return {
        "version": 1,
        "operation_id": operation_id,
        "nonce": "nonce-1",
        "authority_id": "authority-1",
        "tenant": "acme",
        "task_id": task_id,
        "action": "write_file",
        "resource": "/acme/docs/report.txt",
        "relative_path": f"acme/tasks/{task_namespace}/docs/report.txt",
        "temp_name": f".paca-{operation_id}.tmp",
        "backup_name": f"{operation_id}.bak",
        "old_exists": False,
        "old_digest": None,
        "new_digest": "a" * 64,
        "request_digest": "b" * 64,
        "payload_digest": "c" * 64,
    }


def test_filesystem_journal_parser_uses_secure_reader_and_path_validator():
    record = _valid_record()
    raw = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    expected_relative = record["relative_path"]
    reads: list[tuple[str, int]] = []
    validations: list[tuple[str, str, str]] = []

    def read_state_file(name: str, *, maximum: int) -> bytes:
        reads.append((name, maximum))
        return raw

    def validate_resource(resource: str, tenant: str, task_id: str) -> str:
        validations.append((resource, tenant, task_id))
        return str(expected_relative)

    parsed = parse_filesystem_journal(
        str(record["operation_id"]) + ".json",
        read_state_file=read_state_file,
        validate_relative_resource=validate_resource,
    )

    assert parsed == record
    assert reads == [(str(record["operation_id"]) + ".json", 64 * 1024)]
    assert validations == [("/acme/docs/report.txt", "acme", "task-1")]


def test_filesystem_journal_rejects_invalid_name_before_reading_state():
    def unexpected_read(name: str, *, maximum: int) -> bytes:
        raise AssertionError(
            "invalid journal names must be rejected before file access"
        )

    with pytest.raises(ResourceCommitDenied, match="journal filename is invalid"):
        parse_filesystem_journal(
            "../outside.json",
            read_state_file=unexpected_read,
            validate_relative_resource=lambda resource, tenant, task: resource,
        )


def test_filesystem_journal_rejects_unknown_record_fields():
    record = _valid_record()
    record["unexpected"] = True
    raw = json.dumps(record).encode("utf-8")

    with pytest.raises(ResourceCommitDenied, match="fields are incomplete or unknown"):
        parse_filesystem_journal(
            str(record["operation_id"]) + ".json",
            read_state_file=lambda name, *, maximum: raw,
            validate_relative_resource=lambda resource, tenant, task: str(
                record["relative_path"]
            ),
        )


def test_filesystem_journal_receipt_match_binds_all_effect_fields():
    record = _valid_record()
    receipt = {
        "nonce": record["nonce"],
        "authority_id": record["authority_id"],
        "tenant": record["tenant"],
        "task_id": record["task_id"],
        "action": record["action"],
        "resource_key": record["resource"],
        "request_digest": record["request_digest"],
        "payload_digest": record["payload_digest"],
    }

    assert filesystem_receipt_matches(record, receipt)
    receipt["resource_key"] = "/acme/docs/other.txt"
    assert not filesystem_receipt_matches(record, receipt)
