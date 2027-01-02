"""PostgreSQL-backed authority registry for multi-process PACA deployments.

This backend preserves the SQLiteAuthorityRegistry contract while placing
authority, revocation, usage, aggregate quota, message receipts and local
resource-commit state in one shared PostgreSQL database.

Mutating operations take a transaction-scoped table lock before running the
existing registry state machine. This deliberately favours a simple, auditable
serial order over maximum write throughput. All workers must use the same
authoritative primary database. Read replicas, multi-primary writes and failover
rollback semantics are not supported by this reference implementation.
"""

from __future__ import annotations

import math
import re
import secrets
import sqlite3
from contextlib import closing
from typing import Any

from .authority_runtime import AuthorityRegistryError, SQLiteAuthorityRegistry
from .lifecycle_ledger import LifecycleLedgerError

_LOCK_ID = 0x5041434155544852


class _PostgresConnection:
    """Small DB-API compatibility adapter used by the shared registry methods."""

    _WRITE_LOCK = (
        "LOCK TABLE authority_state, policy_epoch_events, authority_records, "
        "authority_revocations, authority_usage, authority_message_receipts, "
        "task_usage, paca_resource_commit_receipts, paca_resource_values, "
        "paca_resource_provenance, paca_resource_access_receipts "
        "IN SHARE ROW EXCLUSIVE MODE"
    )

    def __init__(self, raw: Any, psycopg_module: Any) -> None:
        self.raw = raw
        self.psycopg = psycopg_module

    @staticmethod
    def _translate_sql(statement: str) -> str:
        sql = statement.strip()
        if re.match(r"(?is)^INSERT\s+OR\s+IGNORE\s+INTO\b", sql):
            sql = re.sub(
                r"(?is)^INSERT\s+OR\s+IGNORE\s+INTO\b",
                "INSERT INTO",
                sql,
                count=1,
            )
            sql = sql.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        # Registry SQL uses DB-API qmark placeholders. None of its SQL literals
        # contain question marks, so this narrow translation is unambiguous.
        return sql.replace("?", "%s")

    def execute(self, statement: str, parameters: tuple[Any, ...] = ()) -> Any:
        sql = statement.strip()
        try:
            if sql.upper() == "BEGIN IMMEDIATE":
                self.raw.execute("BEGIN")
                # This lock conflicts with other registry writers across all
                # application processes/hosts connected to the same primary.
                return self.raw.execute(self._WRITE_LOCK)
            translated = self._translate_sql(sql)
            return self.raw.execute(translated, parameters)
        except self.psycopg.errors.UniqueViolation as exc:
            raise sqlite3.IntegrityError(str(exc)) from exc
        except self.psycopg.Error as exc:
            raise sqlite3.DatabaseError(str(exc)) from exc

    def commit(self) -> None:
        self.raw.commit()

    def rollback(self) -> None:
        self.raw.rollback()

    def close(self) -> None:
        self.raw.close()


class PostgresAuthorityRegistry(SQLiteAuthorityRegistry):
    """Shared PostgreSQL backend implementing the SQLite authority-registry API.

    The transaction-wide lock makes revocation/epoch updates linearizable against
    capability consumption, aggregate-quota charging, message receipt insertion
    and fenced resource commits across independent clients using this database.
    It is conservative: writes are serialized at the registry-table level.
    """

    def __init__(
        self,
        dsn: str,
        *,
        clock=None,
        timeout: float = 15.0,
    ) -> None:
        if not isinstance(dsn, str) or not dsn.strip():
            raise ValueError("PostgreSQL DSN must be a non-empty string")
        if not dsn.startswith(("postgresql://", "postgres://")) and "host=" not in dsn:
            raise ValueError("PostgreSQL DSN must identify a PostgreSQL connection")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be finite and positive")
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise ImportError(
                "PostgresAuthorityRegistry requires the optional 'postgres' dependency"
            ) from exc

        import time

        # Never expose a connection string (which may contain a password) through
        # the SQLite-compatible diagnostic attribute.
        self._dsn = dsn
        self.database = "<PostgreSQL authority database>"
        # The persistent opaque ID is stored inside the authority schema, so
        # independent clients match without exposing connection credentials.
        self.authority_store_id = None
        self.timeout = float(timeout)
        self.clock = clock if clock is not None else time.time
        self._psycopg = psycopg
        self._dict_row = dict_row
        self._initialise()

    def _connect(self) -> _PostgresConnection:
        try:
            raw = self._psycopg.connect(
                self._dsn,
                autocommit=True,
                row_factory=self._dict_row,
                connect_timeout=max(1, int(self.timeout)),
            )
        except self._psycopg.Error as exc:
            raise AuthorityRegistryError(
                "could not connect to the PostgreSQL authority database"
            ) from exc
        return _PostgresConnection(raw, self._psycopg)

    def _initialise(self) -> None:
        with closing(self._connect()) as connection:
            # Serialize schema initialization across service replicas.
            connection.execute(f"SELECT pg_advisory_lock({_LOCK_ID})")
            try:
                connection.execute("BEGIN")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS paca_authority_meta "
                    "(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS authority_state ("
                    "singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                    "policy_epoch BIGINT NOT NULL CHECK(policy_epoch>=0))"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS policy_epoch_events ("
                    "epoch BIGINT PRIMARY KEY,"
                    "changed_at BIGINT NOT NULL,"
                    "reason TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS authority_records ("
                    "seq BIGSERIAL PRIMARY KEY,"
                    "authority_id TEXT NOT NULL UNIQUE,"
                    "parent_id TEXT,"
                    "record_json TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE INDEX IF NOT EXISTS authority_parent_idx ON authority_records(parent_id)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS authority_revocations ("
                    "authority_id TEXT PRIMARY KEY REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
                    "revoked_at BIGINT NOT NULL,"
                    "reason TEXT NOT NULL)"
                )

                version_row = connection.execute(
                    "SELECT value FROM paca_authority_meta WHERE key='schema_version'"
                ).fetchone()
                version = int(version_row["value"]) if version_row else 0
                if version > self.SCHEMA_VERSION:
                    raise AuthorityRegistryError(
                        "PostgreSQL authority schema is newer than this package"
                    )

                populated = connection.execute(
                    "SELECT 1 FROM authority_records LIMIT 1"
                ).fetchone()
                if version < 4 and populated is not None:
                    raise AuthorityRegistryError(
                        "PostgreSQL authority database contains capabilities without the "
                        "aggregate task-wide quota; an operator-reviewed offline migration "
                        "is required, and automatic quota inference or usage reset is refused"
                    )

                if version == 0:
                    connection.execute(
                        "INSERT INTO authority_state(singleton,policy_epoch) VALUES(1,0) "
                        "ON CONFLICT(singleton) DO NOTHING"
                    )
                else:
                    state = connection.execute(
                        "SELECT policy_epoch FROM authority_state WHERE singleton=1"
                    ).fetchone()
                    if state is None:
                        raise AuthorityRegistryError(
                            "PostgreSQL authority policy state is missing; refusing to reset the epoch"
                        )

                connection.execute(
                    "CREATE TABLE IF NOT EXISTS authority_usage ("
                    "authority_id TEXT PRIMARY KEY REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
                    "calls_used BIGINT NOT NULL DEFAULT 0 CHECK(calls_used>=0),"
                    "fanout_used BIGINT NOT NULL DEFAULT 0 CHECK(fanout_used>=0))"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS authority_message_receipts ("
                    "principal TEXT NOT NULL,"
                    "tenant TEXT NOT NULL,"
                    "task_id TEXT NOT NULL,"
                    "message_id TEXT NOT NULL,"
                    "authority_id TEXT NOT NULL REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
                    "received_at BIGINT NOT NULL,"
                    "PRIMARY KEY(principal,tenant,task_id,message_id))"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS task_usage ("
                    "tenant TEXT NOT NULL,"
                    "task_id TEXT NOT NULL,"
                    "calls_used BIGINT NOT NULL DEFAULT 0 CHECK(calls_used>=0),"
                    "max_task_calls BIGINT NOT NULL CHECK(max_task_calls>=1),"
                    "PRIMARY KEY(tenant,task_id))"
                )

                missing_authority_usage = connection.execute(
                    "SELECT authority_records.authority_id "
                    "FROM authority_records LEFT JOIN authority_usage USING(authority_id) "
                    "WHERE authority_usage.authority_id IS NULL LIMIT 1"
                ).fetchone()
                if missing_authority_usage is not None:
                    raise AuthorityRegistryError(
                        "PostgreSQL capability usage state is missing for an existing authority"
                    )
                missing_task_usage = connection.execute(
                    "SELECT a.authority_id FROM authority_records a "
                    "LEFT JOIN task_usage t ON t.tenant="
                    "(a.record_json::jsonb->>'tenant') AND t.task_id="
                    "(a.record_json::jsonb->>'task_id') "
                    "WHERE t.tenant IS NULL LIMIT 1"
                ).fetchone()
                if missing_task_usage is not None:
                    raise AuthorityRegistryError(
                        "PostgreSQL aggregate task-usage state is missing for existing authority history"
                    )

                if version < 5:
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
                        "committed_at BIGINT NOT NULL)"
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
                        "version BIGINT NOT NULL CHECK(version>=1),"
                        "authority_id TEXT NOT NULL REFERENCES authority_records(authority_id) ON DELETE RESTRICT,"
                        "request_digest TEXT NOT NULL,"
                        "commit_nonce TEXT NOT NULL UNIQUE REFERENCES paca_resource_commit_receipts(nonce) ON DELETE RESTRICT,"
                        "updated_at BIGINT NOT NULL,"
                        "PRIMARY KEY(tenant,task_id,resource_key))"
                    )
                else:
                    resource_tables = connection.execute(
                        "SELECT to_regclass('paca_resource_commit_receipts') AS receipts,"
                        "to_regclass('paca_resource_values') AS resource_values"
                    ).fetchone()
                    if (
                        resource_tables is None
                        or not resource_tables["receipts"]
                        or not resource_tables["resource_values"]
                    ):
                        raise AuthorityRegistryError(
                            "PostgreSQL resource-commit schema is incomplete; refusing to recreate lost state"
                        )

                if version < 6:
                    connection.execute(
                        "CREATE TABLE IF NOT EXISTS paca_resource_provenance ("
                        "tenant TEXT NOT NULL,"
                        "task_id TEXT NOT NULL,"
                        "resource_key TEXT NOT NULL,"
                        "resource_version BIGINT NOT NULL CHECK(resource_version>=1),"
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
                        "created_at BIGINT NOT NULL,"
                        "PRIMARY KEY(session_id,nonce_digest))"
                    )
                    connection.execute(
                        "CREATE INDEX IF NOT EXISTS paca_resource_access_authority_idx "
                        "ON paca_resource_access_receipts(authority_id,created_at)"
                    )
                else:
                    access_tables = connection.execute(
                        "SELECT to_regclass('paca_resource_provenance') AS provenance,"
                        "to_regclass('paca_resource_access_receipts') AS access_receipts"
                    ).fetchone()
                    if (
                        access_tables is None
                        or not access_tables["provenance"]
                        or not access_tables["access_receipts"]
                    ):
                        raise AuthorityRegistryError(
                            "PostgreSQL broker-resource schema is incomplete; refusing to recreate lost state"
                        )

                if version < 7:
                    connection.execute(
                        "ALTER TABLE paca_resource_commit_receipts "
                        "ADD COLUMN IF NOT EXISTS permit_id TEXT"
                    )
                    connection.execute(
                        "ALTER TABLE paca_resource_commit_receipts "
                        "ADD COLUMN IF NOT EXISTS idempotency_key TEXT"
                    )
                    connection.execute(
                        "ALTER TABLE paca_resource_commit_receipts "
                        "ADD COLUMN IF NOT EXISTS result_version BIGINT"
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
                else:
                    columns = {
                        row["column_name"]
                        for row in connection.execute(
                            "SELECT column_name FROM information_schema.columns "
                            "WHERE table_name='paca_resource_commit_receipts'"
                        ).fetchall()
                    }
                    indexes = {
                        row["indexname"]
                        for row in connection.execute(
                            "SELECT indexname FROM pg_indexes "
                            "WHERE tablename='paca_resource_commit_receipts'"
                        ).fetchall()
                    }
                    if (
                        not {"permit_id", "idempotency_key", "result_version"}
                        <= columns
                        or not {
                            "paca_resource_commit_permit_id_idx",
                            "paca_resource_commit_idempotency_idx",
                        }
                        <= indexes
                    ):
                        raise AuthorityRegistryError(
                            "PostgreSQL version-7 resource commit idempotency schema is incomplete"
                        )
                connection.execute(
                    "INSERT INTO paca_authority_meta(key,value) VALUES('schema_version','7') "
                    "ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value"
                )
                connection.execute(
                    "INSERT INTO paca_authority_meta(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO NOTHING",
                    ("authority_store_id", secrets.token_hex(16)),
                )
                store_row = connection.execute(
                    "SELECT value FROM paca_authority_meta WHERE key='authority_store_id'"
                ).fetchone()
                if store_row is None or not store_row["value"]:
                    raise AuthorityRegistryError(
                        "PostgreSQL authority store identity is missing"
                    )
                self.authority_store_id = "postgresql:" + store_row["value"]
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            # The enclosing closing() context releases the session advisory lock.
            # Avoid a second unlock query in finally: it could mask the real
            # schema-initialization error when the connection has already failed.


_LIFECYCLE_LEDGER_LOCK_ID = 0x504143414C454447


class PostgresLifecycleEffectLedger:
    """Durable shared-primary replay receipts for cooperating agent hosts."""

    def __init__(
        self,
        registry: PostgresAuthorityRegistry,
        *,
        max_receipts: int = 1_000_000,
    ) -> None:
        if not isinstance(registry, PostgresAuthorityRegistry):
            raise TypeError("registry must be a PostgresAuthorityRegistry")
        if (
            isinstance(max_receipts, bool)
            or not isinstance(max_receipts, int)
            or not 128 <= max_receipts <= 10_000_000
        ):
            raise ValueError("max_receipts must be between 128 and 10000000")
        self._registry = registry
        self.max_receipts = max_receipts
        self._initialise()

    def _initialise(self) -> None:
        try:
            with closing(self._registry._connect()) as connection:
                connection.execute(
                    f"SELECT pg_advisory_lock({_LIFECYCLE_LEDGER_LOCK_ID})"
                )
                connection.execute("BEGIN")
                try:
                    marker = connection.execute(
                        "SELECT value FROM paca_authority_meta "
                        "WHERE key='lifecycle_effect_ledger_schema_version'"
                    ).fetchone()
                    table = connection.execute(
                        "SELECT to_regclass('paca_lifecycle_effect_receipts') AS receipts"
                    ).fetchone()
                    if marker is None:
                        if table is not None and table["receipts"]:
                            raise LifecycleLedgerError(
                                "PostgreSQL lifecycle receipt table exists without its schema marker"
                            )
                        connection.execute(
                            "CREATE TABLE paca_lifecycle_effect_receipts ("
                            "request_digest TEXT PRIMARY KEY NOT NULL "
                            "CHECK(length(request_digest)=64),"
                            "session_id TEXT NOT NULL,"
                            "action TEXT NOT NULL,"
                            "claimed_at DOUBLE PRECISION NOT NULL)"
                        )
                        connection.execute(
                            "INSERT INTO paca_authority_meta(key,value) "
                            "VALUES('lifecycle_effect_ledger_schema_version','1')"
                        )
                    elif (
                        marker["value"] != "1" or table is None or not table["receipts"]
                    ):
                        raise LifecycleLedgerError(
                            "PostgreSQL lifecycle receipt schema is missing or unsupported; refusing to recreate state"
                        )
                    else:
                        columns = {
                            row["column_name"]
                            for row in connection.execute(
                                "SELECT column_name FROM information_schema.columns "
                                "WHERE table_schema=current_schema() "
                                "AND table_name='paca_lifecycle_effect_receipts'"
                            ).fetchall()
                        }
                        if (
                            not {
                                "request_digest",
                                "session_id",
                                "action",
                                "claimed_at",
                            }
                            <= columns
                        ):
                            raise LifecycleLedgerError(
                                "PostgreSQL lifecycle receipt schema is incomplete"
                            )
                        primary_key_columns = [
                            row["column_name"]
                            for row in connection.execute(
                                "SELECT kcu.column_name "
                                "FROM information_schema.table_constraints AS tc "
                                "JOIN information_schema.key_column_usage AS kcu "
                                "ON tc.constraint_name=kcu.constraint_name "
                                "AND tc.table_schema=kcu.table_schema "
                                "AND tc.table_name=kcu.table_name "
                                "WHERE tc.table_schema=current_schema() "
                                "AND tc.table_name='paca_lifecycle_effect_receipts' "
                                "AND tc.constraint_type='PRIMARY KEY' "
                                "ORDER BY kcu.ordinal_position"
                            ).fetchall()
                        ]
                        if primary_key_columns != ["request_digest"]:
                            raise LifecycleLedgerError(
                                "PostgreSQL lifecycle receipt digest uniqueness is missing"
                            )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
        except LifecycleLedgerError:
            raise
        except (AuthorityRegistryError, sqlite3.Error) as exc:
            raise LifecycleLedgerError(
                "could not initialize PostgreSQL lifecycle replay ledger"
            ) from exc

    def claim(
        self,
        *,
        digest: str,
        session_id: str,
        action: str,
        created_at: float,
    ) -> bool:
        """Atomically claim a digest across clients on the same PostgreSQL primary."""
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("digest must be a lowercase SHA-256 hexadecimal value")
        if not isinstance(session_id, str) or not session_id or "\x00" in session_id:
            raise ValueError("session_id must be a non-empty NUL-free string")
        if not isinstance(action, str) or not action or "\x00" in action:
            raise ValueError("action must be a non-empty NUL-free string")
        if (
            isinstance(created_at, bool)
            or not isinstance(created_at, (int, float))
            or not math.isfinite(float(created_at))
            or created_at < 0
        ):
            raise ValueError("created_at must be a finite non-negative timestamp")
        try:
            with closing(self._registry._connect()) as connection:
                connection.execute("BEGIN")
                try:
                    connection.execute(
                        "LOCK TABLE paca_lifecycle_effect_receipts "
                        "IN SHARE ROW EXCLUSIVE MODE"
                    )
                    existing = connection.execute(
                        "SELECT 1 FROM paca_lifecycle_effect_receipts "
                        "WHERE request_digest=?",
                        (digest,),
                    ).fetchone()
                    if existing is not None:
                        connection.commit()
                        return False
                    row = connection.execute(
                        "SELECT COUNT(*) AS receipt_count "
                        "FROM paca_lifecycle_effect_receipts"
                    ).fetchone()
                    if int(row["receipt_count"]) >= self.max_receipts:
                        raise LifecycleLedgerError(
                            "PostgreSQL lifecycle replay ledger capacity is exhausted"
                        )
                    connection.execute(
                        "INSERT INTO paca_lifecycle_effect_receipts "
                        "(request_digest,session_id,action,claimed_at) VALUES(?,?,?,?)",
                        (digest, session_id, action, float(created_at)),
                    )
                    connection.commit()
                    return True
                except Exception:
                    connection.rollback()
                    raise
        except LifecycleLedgerError:
            raise
        except (AuthorityRegistryError, sqlite3.Error) as exc:
            raise LifecycleLedgerError(
                "PostgreSQL lifecycle replay claim failed"
            ) from exc

    def receipt_count(self) -> int:
        """Return the number of retained shared-primary receipts."""
        try:
            with closing(self._registry._connect()) as connection:
                row = connection.execute(
                    "SELECT COUNT(*) AS receipt_count "
                    "FROM paca_lifecycle_effect_receipts"
                ).fetchone()
                return int(row["receipt_count"])
        except (AuthorityRegistryError, sqlite3.Error) as exc:
            raise LifecycleLedgerError(
                "could not read PostgreSQL lifecycle replay ledger"
            ) from exc



__all__ = [
    "PostgresAuthorityRegistry",
    "PostgresLifecycleEffectLedger",
]
