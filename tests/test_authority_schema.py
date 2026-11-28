from __future__ import annotations

import sqlite3

from paca.authority_registry import SQLiteAuthorityRegistry


def test_authority_registry_schema_initializes_and_preserves_store_identity(tmp_path):
    database = tmp_path / "authority.sqlite3"

    first = SQLiteAuthorityRegistry(database)
    initial_store_id = first.authority_store_id

    with sqlite3.connect(database) as connection:
        version = connection.execute(
            "SELECT value FROM paca_authority_meta WHERE key='schema_version'"
        ).fetchone()[0]
        commit_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(paca_resource_commit_receipts)"
            )
        }
        commit_indexes = {
            row[1]
            for row in connection.execute(
                "PRAGMA index_list(paca_resource_commit_receipts)"
            )
        }

    assert version == "7"
    assert {"permit_id", "idempotency_key", "result_version"} <= commit_columns
    assert {
        "paca_resource_commit_permit_id_idx",
        "paca_resource_commit_idempotency_idx",
    } <= commit_indexes

    reopened = SQLiteAuthorityRegistry(database)
    assert reopened.authority_store_id == initial_store_id
