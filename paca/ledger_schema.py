"""SQLite operation-ledger schema creation and fail-closed migration.

Connection creation, WAL configuration, retry policy and transaction ownership
remain in :mod:`paca.ledger`. This module owns only the schema contract.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable


ErrorFactory = Callable[[str], Exception]


def initialize_operation_ledger_schema(
    conn: sqlite3.Connection,
    *,
    error_factory: ErrorFactory,
) -> None:
    """Create the base tables, then validate or safely migrate their schema."""
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS capability_state (
                cap_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                authority_digest TEXT NOT NULL,
                calls INTEGER NOT NULL DEFAULT 0 CHECK (calls >= 0)
            );
            CREATE TABLE IF NOT EXISTS task_state (
                task_scope TEXT PRIMARY KEY,
                strikes INTEGER NOT NULL DEFAULT 0 CHECK (strikes >= 0)
            );
            CREATE TABLE IF NOT EXISTS destinations (
                task_scope TEXT NOT NULL,
                destination TEXT NOT NULL,
                PRIMARY KEY (task_scope, destination)
            );
            CREATE TABLE IF NOT EXISTS operations (
                operation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                cap_id TEXT NOT NULL,
                tenant TEXT NOT NULL,
                task_scope TEXT NOT NULL,
                task_id TEXT NOT NULL,
                action TEXT NOT NULL,
                request_digest TEXT NOT NULL,
                decision TEXT NOT NULL,
                checks_json TEXT NOT NULL,
                execution_state TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token_hash TEXT PRIMARY KEY,
                operation_id INTEGER NOT NULL REFERENCES operations(operation_id),
                request_digest TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('issued', 'consumed', 'expired')),
                issued_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                consumed_at REAL
            );
            """
        )
    validate_operation_ledger_schema(conn, error_factory=error_factory)


def validate_operation_ledger_schema(
    conn: sqlite3.Connection,
    *,
    error_factory: ErrorFactory,
) -> None:
def _validate_scope_schema(conn: sqlite3.Connection) -> None:
    """Validate tenant-scoped quotas and operation-history identity.

    Legacy task counters and operation records lack a trusted tenant mapping.
    Populated legacy databases fail closed and require an operator-reviewed
    offline migration. Empty legacy schemas may be recreated automatically.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS ledger_meta "
            "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        version_row = conn.execute(
            "SELECT value FROM ledger_meta WHERE key='schema_version'"
        ).fetchone()
        task_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(task_state)")
        }
        destination_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(destinations)")
        }
        operation_columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(operations)")
        }
        required_operation_columns = {
            "tenant",
            "task_scope",
            "task_id",
        }
        legacy_or_incomplete = (
            "task_id" in task_columns
            or "task_scope" not in task_columns
            or "task_id" in destination_columns
            or "task_scope" not in destination_columns
            or not required_operation_columns.issubset(operation_columns)
        )

        version = 0
        if version_row is not None:
            try:
                version = int(version_row["value"])
            except (TypeError, ValueError) as exc:
                raise error_factory(
                    "operation ledger schema version is invalid"
                ) from exc
            if version not in {2, 3}:
                raise error_factory("operation ledger schema version is unsupported")

        if version == 3 and not legacy_or_incomplete:
            conn.execute(
                "CREATE INDEX IF NOT EXISTS operations_task_created "
                "ON operations(task_scope, created_at)"
            )
            conn.commit()
            return

        populated = False
        for table in (
            "capability_state",
            "task_state",
            "destinations",
            "operations",
            "tokens",
        ):
            if (
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
                is not None
            ):
                populated = True
                break
        if populated:
            raise error_factory(
                "legacy or inconsistent operation ledger contains persisted state without "
                "complete tenant-scoped task and audit identity; a reviewed offline migration "
                "with trusted task-to-tenant mappings is required"
            )

        # Only empty legacy databases are safe to rebuild automatically.
        # Tokens reference operations, so drop them before replacing history.
        conn.execute("DROP TABLE IF EXISTS tokens")
        conn.execute("DROP TABLE IF EXISTS operations")
        conn.execute("DROP TABLE IF EXISTS destinations")
        conn.execute("DROP TABLE IF EXISTS task_state")
        conn.execute(
            "CREATE TABLE task_state ("
            "task_scope TEXT PRIMARY KEY,"
            "strikes INTEGER NOT NULL DEFAULT 0 CHECK (strikes >= 0))"
        )
        conn.execute(
            "CREATE TABLE destinations ("
            "task_scope TEXT NOT NULL,"
            "destination TEXT NOT NULL,"
            "PRIMARY KEY (task_scope, destination))"
        )
        conn.execute(
            "CREATE TABLE operations ("
            "operation_id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "cap_id TEXT NOT NULL,"
            "tenant TEXT NOT NULL,"
            "task_scope TEXT NOT NULL,"
            "task_id TEXT NOT NULL,"
            "action TEXT NOT NULL,"
            "request_digest TEXT NOT NULL,"
            "decision TEXT NOT NULL,"
            "checks_json TEXT NOT NULL,"
            "execution_state TEXT NOT NULL,"
            "created_at REAL NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE tokens ("
            "token_hash TEXT PRIMARY KEY,"
            "operation_id INTEGER NOT NULL REFERENCES operations(operation_id),"
            "request_digest TEXT NOT NULL,"
            "state TEXT NOT NULL CHECK (state IN ('issued', 'consumed', 'expired')),"
            "issued_at REAL NOT NULL,"
            "expires_at REAL NOT NULL,"
            "consumed_at REAL)"
        )
        conn.execute(
            "CREATE INDEX operations_task_created "
            "ON operations(task_scope, created_at)"
        )
        conn.execute(
            "INSERT INTO ledger_meta(key,value) VALUES('schema_version','3') "
            "ON CONFLICT(key) DO UPDATE SET value='3'"
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


