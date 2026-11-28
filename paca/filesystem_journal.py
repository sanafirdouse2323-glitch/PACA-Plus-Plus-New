"""Pure validation of the durable filesystem commit journal record."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from .resource_commit import ResourceCommitDenied


def parse_filesystem_journal(
    journal_name: str,
    *,
    read_state_file: Callable[..., bytes],
    validate_relative_resource: Callable[[str, str, str], str],
) -> dict[str, Any]:
    """Read through the supplied secure state-file callback, then validate a journal.

    File access remains owned by the filesystem executor. This helper validates
    only the journal filename, JSON shape, digest fields and resource binding.
    """
    if (
        not isinstance(journal_name, str)
        or len(journal_name) != 37
        or not journal_name.endswith(".json")
    ):
        raise ResourceCommitDenied("filesystem journal filename is invalid")
    operation_id = journal_name[:-5]
    if len(operation_id) != 32 or any(
        character not in "0123456789abcdef" for character in operation_id
    ):
        raise ResourceCommitDenied("filesystem journal operation ID is invalid")
    raw = read_state_file(journal_name, maximum=64 * 1024)
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ResourceCommitDenied("filesystem journal is malformed") from exc
    expected = {
        "version",
        "operation_id",
        "nonce",
        "authority_id",
        "tenant",
        "task_id",
        "action",
        "resource",
        "relative_path",
        "temp_name",
        "backup_name",
        "old_exists",
        "old_digest",
        "new_digest",
        "request_digest",
        "payload_digest",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise ResourceCommitDenied(
            "filesystem journal fields are incomplete or unknown"
        )
    if value["version"] != 1 or value["operation_id"] != operation_id:
        raise ResourceCommitDenied(
            "filesystem journal version or identity is invalid"
        )
    if value["temp_name"] != f".paca-{operation_id}.tmp":
        raise ResourceCommitDenied("filesystem journal staging filename is invalid")
    if value["backup_name"] != f"{operation_id}.bak":
        raise ResourceCommitDenied("filesystem journal backup filename is invalid")
    for field in (
        "nonce",
        "authority_id",
        "tenant",
        "task_id",
        "action",
        "resource",
        "relative_path",
        "request_digest",
        "payload_digest",
        "new_digest",
    ):
        if not isinstance(value[field], str) or not value[field]:
            raise ResourceCommitDenied(f"filesystem journal {field} is invalid")
    for field in ("request_digest", "payload_digest", "new_digest"):
        digest = value[field]
        if len(digest) != 64 or any(
            character not in "0123456789abcdef" for character in digest
        ):
            raise ResourceCommitDenied(
                f"filesystem journal {field} is not a SHA-256 digest"
            )
    if not isinstance(value["old_exists"], bool):
        raise ResourceCommitDenied("filesystem journal old_exists flag is invalid")
    if value["old_exists"]:
        digest = value["old_digest"]
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ResourceCommitDenied("filesystem journal old_digest is invalid")
    elif value["old_digest"] is not None:
        raise ResourceCommitDenied(
            "filesystem journal has an unexpected old digest"
        )
    relative = validate_relative_resource(
        value["resource"],
        value["tenant"],
        value["task_id"],
    )
    if relative != value["relative_path"]:
        raise ResourceCommitDenied(
            "filesystem journal resource path is inconsistent"
        )
    return value


def filesystem_receipt_matches(
    record: Mapping[str, Any],
    receipt: Mapping[str, Any],
) -> bool:
    """Match a recovery journal to its durable authority commit receipt."""
    fields = (
        ("nonce", "nonce"),
        ("authority_id", "authority_id"),
        ("tenant", "tenant"),
        ("task_id", "task_id"),
        ("action", "action"),
        ("resource", "resource_key"),
        ("request_digest", "request_digest"),
        ("payload_digest", "payload_digest"),
    )
    return all(record[left] == receipt.get(right) for left, right in fields)
