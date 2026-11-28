"""SQLite authority schema creation and versioned migrations.

Schema evolution is kept separate from runtime authority operations. The caller
owns the write transaction and must commit or roll it back.
"""

from __future__ import annotations

import secrets
import sqlite3
from collections.abc import Callable


def initialize_authority_schema(
    connection: sqlite3.Connection,
    *,
    schema_version: int,
    error_factory: Callable[[str], Exception],
) -> str:
    """Create or migrate authority tables inside the caller's transaction."""
    connection.execute(
        "CREATE TABLE IF NOT EXISTS paca_authority_meta "
        "(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
    )
    row = connection.execute(
        "SELECT value FROM paca_authority_meta WHERE key='schema_version'"
    ).fetchone()
    version = int(row["value"]) if row else 0
    if version > schema_version:
        raise error_factory(
            "authority database schema is newer than this package"
        )
    if version < 1:
        connection.execute(
            "CREATE TABLE authority_state ("
            "singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
            "policy_epoch INTEGER NOT NULL CHECK(policy_epoch>=0))"
        )
        connection.execute(
            "INSERT INTO authority_state(singleton,policy_epoch) VALUES(1,0)"
        )
        connection.execute(
            "CREATE TABLE policy_epoch_events ("
            "epoch INTEGER PRIMARY KEY,"
            "changed_at INTEGER NOT NULL,"
            "reason TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE authority_records ("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT,"
            "authority_id TEXT NOT NULL UNIQUE,"
            "parent_id TEXT,"
            "record_json TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE INDEX authority_parent_idx ON authority_records(parent_id)"
        )
        connection.execute(
            "CREATE TABLE authority_revocations ("
            "authority_id TEXT PRIMARY KEY REFERENCES authority_records(authority_id),"
            "revoked_at INTEGER NOT NULL,"
            "reason TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO paca_authority_meta(key,value) VALUES('schema_version','1')"
        )
    if version < 2:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS authority_usage ("
            "authority_id TEXT PRIMARY KEY REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
            "calls_used INTEGER NOT NULL DEFAULT 0 CHECK(calls_used>=0),"
            "fanout_used INTEGER NOT NULL DEFAULT 0 CHECK(fanout_used>=0))"
        )
        connection.execute(
            "INSERT OR IGNORE INTO authority_usage(authority_id,calls_used,fanout_used) "
            "SELECT authority_id,0,0 FROM authority_records"
        )
        connection.execute(
            "UPDATE paca_authority_meta SET value='2' WHERE key='schema_version'"
        )
    if version < 3:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS authority_message_receipts ("
            "principal TEXT NOT NULL,"
            "tenant TEXT NOT NULL,"
            "task_id TEXT NOT NULL,"
            "message_id TEXT NOT NULL,"
            "authority_id TEXT NOT NULL REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
            "received_at INTEGER NOT NULL,"
            "PRIMARY KEY(principal,tenant,task_id,message_id))"
        )
        connection.execute(
            "UPDATE paca_authority_meta SET value='3' WHERE key='schema_version'"
        )
    if version < 4:
        populated = connection.execute(
            "SELECT 1 FROM authority_records LIMIT 1"
        ).fetchone()
        if populated is not None:
            raise error_factory(
                "authority database contains existing v3 or older capabilities without "
                "an aggregate task quota; an operator-reviewed offline migration is "
                "required, and automatic quota inference or usage reset is refused"
            )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS task_usage ("
            "tenant TEXT NOT NULL,"
            "task_id TEXT NOT NULL,"
            "calls_used INTEGER NOT NULL DEFAULT 0 CHECK(calls_used>=0),"
            "max_task_calls INTEGER NOT NULL CHECK(max_task_calls>=1),"
            "PRIMARY KEY(tenant,task_id))"
        )
        connection.execute(
            "UPDATE paca_authority_meta SET value='4' WHERE key='schema_version'"
        )
    if version < 5:
        # Local resource state and commit receipts deliberately share
        # the authority database. BEGIN IMMEDIATE therefore serializes
        # a resource commit against revoke()/advance_policy_epoch().
        connection.execute(
            "CREATE TABLE IF NOT EXISTS paca_resource_commit_receipts ("
            "nonce TEXT PRIMARY KEY,"
            "authority_id TEXT NOT NULL REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
            "tenant TEXT NOT NULL,"
            "task_id TEXT NOT NULL,"
            "action TEXT NOT NULL,"
            "resource_key TEXT NOT NULL,"
            "request_digest TEXT NOT NULL,"
            "payload_digest TEXT NOT NULL,"
            "committed_at INTEGER NOT NULL)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS paca_resource_commit_authority_idx "
            "ON paca_resource_commit_receipts(authority_id,committed_at)"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS paca_resource_values ("
            "tenant TEXT NOT NULL,"
            "task_id TEXT NOT NULL,"
            "resource_key TEXT NOT NULL,"
            "action TEXT NOT NULL,"
            "value_json TEXT NOT NULL,"
            "payload_digest TEXT NOT NULL,"
            "version INTEGER NOT NULL CHECK(version>=1),"
            "authority_id TEXT NOT NULL REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
            "request_digest TEXT NOT NULL,"
            "commit_nonce TEXT NOT NULL UNIQUE REFERENCES paca_resource_commit_receipts(nonce) ON DELETE RESTRICT,"
            "updated_at INTEGER NOT NULL,"
            "PRIMARY KEY(tenant,task_id,resource_key))"
        )
        connection.execute(
            "UPDATE paca_authority_meta SET value='5' WHERE key='schema_version'"
        )
    if version < 6:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS paca_resource_provenance ("
            "tenant TEXT NOT NULL,"
            "task_id TEXT NOT NULL,"
            "resource_key TEXT NOT NULL,"
            "resource_version INTEGER NOT NULL CHECK(resource_version>=1),"
            "metadata_json TEXT NOT NULL,"
            "PRIMARY KEY(tenant,task_id,resource_key,resource_version))"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS paca_resource_access_receipts ("
            "session_id TEXT NOT NULL,"
            "nonce_digest TEXT NOT NULL,"
            "operation_id TEXT NOT NULL UNIQUE,"
            "authority_id TEXT NOT NULL REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
            "tenant TEXT NOT NULL,"
            "task_id TEXT NOT NULL,"
            "action TEXT NOT NULL,"
            "resource_key TEXT NOT NULL,"
            "request_digest TEXT NOT NULL,"
            "payload_digest TEXT,"
            "outcome TEXT NOT NULL,"
            "created_at INTEGER NOT NULL,"
            "PRIMARY KEY(session_id,nonce_digest))"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS paca_resource_access_authority_idx "
            "ON paca_resource_access_receipts(authority_id,created_at)"
        )
        connection.execute(
            "UPDATE paca_authority_meta SET value='6' WHERE key='schema_version'"
        )
    if version < 7:
        commit_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(paca_resource_commit_receipts)"
            ).fetchall()
        }
        for column, declaration in (
            ("permit_id", "TEXT"),
            ("idempotency_key", "TEXT"),
            ("result_version", "INTEGER"),
        ):
            if column not in commit_columns:
                connection.execute(
                    "ALTER TABLE paca_resource_commit_receipts "
                    f"ADD COLUMN {column} {declaration}"
                )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS "
            "paca_resource_commit_permit_id_idx "
            "ON paca_resource_commit_receipts(permit_id) "
            "WHERE permit_id IS NOT NULL"
        )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS "
            "paca_resource_commit_idempotency_idx "
            "ON paca_resource_commit_receipts(tenant,task_id,idempotency_key) "
            "WHERE idempotency_key IS NOT NULL"
        )
        connection.execute(
            "UPDATE paca_authority_meta SET value='7' WHERE key='schema_version'"
        )
    else:
        commit_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(paca_resource_commit_receipts)"
            ).fetchall()
        }
        indexes = {
            row["name"]
            for row in connection.execute(
                "PRAGMA index_list(paca_resource_commit_receipts)"
            ).fetchall()
        }
        if (
            not {"permit_id", "idempotency_key", "result_version"}
            <= commit_columns
            or not {
                "paca_resource_commit_permit_id_idx",
                "paca_resource_commit_idempotency_idx",
            }
            <= indexes
        ):
            raise error_factory(
                "version-7 resource commit idempotency schema is incomplete"
            )
    connection.execute(
        "INSERT OR IGNORE INTO paca_authority_meta(key,value) VALUES(?,?)",
        ("authority_store_id", secrets.token_hex(16)),
    )
    store_row = connection.execute(
        "SELECT value FROM paca_authority_meta WHERE key='authority_store_id'"
    ).fetchone()
    if store_row is None or not store_row["value"]:
        raise error_factory(
            "authority database store identity is missing"
        )
    return "sqlite:" + store_row["value"]
