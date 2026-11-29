"""Durable transactional operation and single-use token state.

SQLite gives restart-safe, multi-process coordination on one host when every
worker uses the same local database file. It is not a multi-host database.
Deployments spanning hosts must implement the same contract with a transactional
server database such as PostgreSQL.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Protocol,
)

from .ledger_schema import (
    create_operation_ledger_schema,
    validate_operation_ledger_schema,
)

if TYPE_CHECKING:
    from .runtime import Capability


class LedgerError(RuntimeError):
    """Base class for fail-closed ledger errors."""


class CapabilityConflict(LedgerError):
    """A capability identifier was reused with different authority."""


@dataclass(frozen=True)
class LedgerState:
    calls: int
    strikes: int
    destinations: frozenset[str]


def task_scope_key(tenant: str, task_id: str) -> str:
    """Return a stable opaque identity for one tenant's task namespace.

    Task identifiers are application supplied and are not globally unique. All
    task-wide counters must therefore be keyed by both authenticated tenant and
    task ID, not by the task ID alone.
    """
    if not isinstance(tenant, str) or not tenant:
        raise ValueError("tenant must be a non-empty string")
    if not isinstance(task_id, str) or not task_id:
        raise ValueError("task_id must be a non-empty string")
    encoded = json.dumps(
        [tenant, task_id],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class OperationLedger(Protocol):
    """Storage contract consumed by the reference Monitor."""

    def register_capability(self, capability: Capability) -> LedgerState: ...
    def issue_authorization(
        self,
        capability: Capability,
        action: str,
        digest: str,
        checks: Iterable[str],
        destination: str | None,
        consequential: bool,
        quarantine_after: int,
    ) -> tuple[str | None, str | None]: ...
    def record_decision(
        self,
        capability: Capability,
        action: str,
        digest: str,
        verdict: str,
        checks: Iterable[str],
        consequential: bool,
    ) -> None: ...
    def consume_token(self, token: str, digest: str) -> bool: ...


class SQLiteOperationLedger:
    """SQLite-backed ledger with atomic call-budget and token transitions.

    The database path is trusted deployment configuration. Use a private local
    filesystem, protect backups, and keep the database on persistent storage.
    SQLite serializes writers with BEGIN IMMEDIATE. Do not put this database on
    an untrusted or network filesystem or treat this backend as multi-host state.
    """

    def __init__(
        self,
        database: str | os.PathLike[str],
        token_ttl_seconds: float = 60.0,
        timeout_seconds: float = 10.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if token_ttl_seconds <= 0 or timeout_seconds <= 0:
            raise ValueError("ledger timeouts must be positive")
        raw_path = os.fspath(database)
        if raw_path == ":memory:":
            raise ValueError("a persistent file-backed database is required")
        self.path = os.path.abspath(raw_path)
        self.token_ttl_seconds = float(token_ttl_seconds)
        self.timeout_seconds = float(timeout_seconds)
        self._clock = clock
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        if os.path.islink(self.path):
            raise ValueError("ledger database path must not be a symlink")
        try:
            fd = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self._initialise()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.path, timeout=self.timeout_seconds, isolation_level=None
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(f"PRAGMA busy_timeout = {int(self.timeout_seconds * 1000)}")
        return conn

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialise(self) -> None:
        # Multiple workers may start simultaneously against a newly-created file.
        # journal_mode changes require a schema-level lock, and SQLite may report
        # SQLITE_BUSY immediately for that PRAGMA despite busy_timeout. Retry the
        # complete idempotent initialization for a bounded period.
        deadline = time.monotonic() + self.timeout_seconds
        delay = 0.02
        while True:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = FULL")
                create_operation_ledger_schema(conn)
                self._validate_scope_schema(conn)
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or time.monotonic() >= deadline:
                    raise LedgerError(
                        "could not initialise persistent operation ledger"
                    ) from exc
                time.sleep(delay)
                delay = min(delay * 2, 0.25)
            except sqlite3.Error as exc:
                raise LedgerError(
                    "could not initialise persistent operation ledger"
                ) from exc
            finally:
                conn.close()

    @staticmethod
    def _validate_scope_schema(conn: sqlite3.Connection) -> None:
        """Compatibility wrapper for the established schema-validation hook."""
        validate_operation_ledger_schema(conn, error_factory=LedgerError)

    @staticmethod
    def _authority_digest(capability: Capability) -> str:
        # The authority-lineage snapshot includes issuer, purpose, policy epoch
        # and parent-chain digest. Bind the entire immutable record so a reused
        # capability ID cannot inherit counters under changed authority metadata.
        capability.validate_authority_lineage()
        lineage = capability.authority_lineage
        authority: dict[str, object] = {
            "principal": capability.principal,
            "tenant": capability.tenant,
            "task_id": capability.task_id,
            "role": capability.role,
            "grants": {
                action: sorted(patterns)
                for action, patterns in sorted(capability.grants.items())
            },
            "expires": capability.expires,
            "max_calls": capability.max_calls,
            "max_fanout": capability.max_fanout,
            "tool_pins": dict(sorted(capability.tool_pins.items())),
            "parent": capability.parent,
            "authority_lineage": lineage.as_dict() if lineage is not None else None,
        }
        payload = json.dumps(
            authority, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _ensure_capability(
        self, conn: sqlite3.Connection, capability: Capability
    ) -> None:
        fingerprint = self._authority_digest(capability)
        row = conn.execute(
            "SELECT task_id, authority_digest FROM capability_state WHERE cap_id = ?",
            (capability.cap_id,),
        ).fetchone()
        if row is None:
            conn.execute(
                """INSERT INTO capability_state
                   (cap_id, task_id, authority_digest, calls) VALUES (?, ?, ?, 0)""",
                (capability.cap_id, capability.task_id, fingerprint),
            )
        elif (
            row["task_id"] != capability.task_id
            or row["authority_digest"] != fingerprint
        ):
            raise CapabilityConflict(
                "capability identifier is already bound to different authority"
            )
        scope = task_scope_key(capability.tenant, capability.task_id)
        conn.execute(
            "INSERT INTO task_state(task_scope, strikes) VALUES (?, 0) "
            "ON CONFLICT(task_scope) DO NOTHING",
            (scope,),
        )

    @staticmethod
    def _read_state(conn: sqlite3.Connection, capability: Capability) -> LedgerState:
        cap_row = conn.execute(
            "SELECT calls FROM capability_state WHERE cap_id = ?",
            (capability.cap_id,),
        ).fetchone()
        scope = task_scope_key(capability.tenant, capability.task_id)
        task_row = conn.execute(
            "SELECT strikes FROM task_state WHERE task_scope = ?",
            (scope,),
        ).fetchone()
        dest_rows = conn.execute(
            "SELECT destination FROM destinations WHERE task_scope = ?",
            (scope,),
        ).fetchall()
        if cap_row is None or task_row is None:
            raise LedgerError("capability state disappeared during transaction")
        return LedgerState(
            calls=int(cap_row["calls"]),
            strikes=int(task_row["strikes"]),
            destinations=frozenset(str(row["destination"]) for row in dest_rows),
        )

    def register_capability(self, capability: Capability) -> LedgerState:
        try:
            with self._transaction() as conn:
                self._ensure_capability(conn, capability)
                return self._read_state(conn, capability)
        except (CapabilityConflict, LedgerError):
            raise
        except sqlite3.Error as exc:
            raise LedgerError("could not read persistent capability state") from exc

    @staticmethod
    def _insert_operation(
        conn: sqlite3.Connection,
        capability: Capability,
        action: str,
        digest: str,
        verdict: str,
        checks: Iterable[str],
        execution_state: str,
        created_at: float,
    ) -> int:
        cursor = conn.execute(
            """INSERT INTO operations
               (cap_id, tenant, task_scope, task_id, action, request_digest,
                decision, checks_json, execution_state, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                capability.cap_id,
                capability.tenant,
                task_scope_key(capability.tenant, capability.task_id),
                capability.task_id,
                action,
                digest,
                verdict,
                json.dumps(sorted(set(checks)), separators=(",", ":")),
                execution_state,
                created_at,
            ),
        )
        return int(cursor.lastrowid)

    @staticmethod
    def _increment_strike(
        conn: sqlite3.Connection, capability: Capability, consequential: bool
    ) -> None:
        if consequential:
            conn.execute(
                "UPDATE task_state SET strikes = strikes + 1 WHERE task_scope = ?",
                (task_scope_key(capability.tenant, capability.task_id),),
            )

    def issue_authorization(
        self,
        capability: Capability,
        action: str,
        digest: str,
        checks: Iterable[str] = (),
        destination: str | None = None,
        consequential: bool = True,
        quarantine_after: int = 3,
    ) -> tuple[str | None, str | None]:
        """Atomically reserve budgets and issue a random single-use token.

        Returns (token, None) on success or (None, failure_check) on a
        transactionally detected C12, C2 or C8 limit.
        """
        now = float(self._clock())
        base_checks = set(checks)
        try:
            with self._transaction() as conn:
                self._ensure_capability(conn, capability)
                state = self._read_state(conn, capability)
                failure: str | None = None
                if consequential and state.strikes >= quarantine_after:
                    failure = "C12"
                elif state.calls >= capability.max_calls:
                    failure = "C2"
                elif (
                    destination
                    and destination not in state.destinations
                    and len(state.destinations) >= capability.max_fanout
                ):
                    failure = "C8"

                if failure is not None:
                    self._insert_operation(
                        conn,
                        capability,
                        action,
                        digest,
                        "deny",
                        base_checks | {failure},
                        "not_executed",
                        now,
                    )
                    self._increment_strike(conn, capability, consequential)
                    return None, failure

                raw_token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
                operation_id = self._insert_operation(
                    conn,
                    capability,
                    action,
                    digest,
                    "allow",
                    base_checks,
                    "issued",
                    now,
                )
                conn.execute(
                    "UPDATE capability_state SET calls = calls + 1 WHERE cap_id = ?",
                    (capability.cap_id,),
                )
                if destination:
                    conn.execute(
                        "INSERT INTO destinations(task_scope, destination) VALUES (?, ?) "
                        "ON CONFLICT(task_scope, destination) DO NOTHING",
                        (
                            task_scope_key(capability.tenant, capability.task_id),
                            destination,
                        ),
                    )
                conn.execute(
                    """INSERT INTO tokens
                       (token_hash, operation_id, request_digest, state, issued_at, expires_at)
                       VALUES (?, ?, ?, 'issued', ?, ?)""",
                    (
                        token_hash,
                        operation_id,
                        digest,
                        now,
                        now + self.token_ttl_seconds,
                    ),
                )
                return raw_token, None
        except (CapabilityConflict, LedgerError):
            raise
        except sqlite3.Error as exc:
            raise LedgerError("could not atomically issue authorisation token") from exc

    def record_decision(
        self,
        capability: Capability,
        action: str,
        digest: str,
        verdict: str,
        checks: Iterable[str] = (),
        consequential: bool = True,
    ) -> None:
        if verdict not in {"deny", "needs_approval"}:
            raise ValueError("record_decision accepts only non-authorising verdicts")
        now = float(self._clock())
        try:
            with self._transaction() as conn:
                self._ensure_capability(conn, capability)
                self._insert_operation(
                    conn,
                    capability,
                    action,
                    digest,
                    verdict,
                    checks,
                    "not_executed",
                    now,
                )
                if verdict == "deny":
                    self._increment_strike(conn, capability, consequential)
        except (CapabilityConflict, LedgerError):
            raise
        except sqlite3.Error as exc:
            raise LedgerError("could not persist authorisation decision") from exc

    def consume_token(self, token: str, digest: str) -> bool:
        """Atomically consume a token once, only for its exact digest and TTL."""
        if not isinstance(token, str) or not token:
            return False
        now = float(self._clock())
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        try:
            with self._transaction() as conn:
                row = conn.execute(
                    """SELECT operation_id, request_digest, state, expires_at
                       FROM tokens WHERE token_hash = ?""",
                    (token_hash,),
                ).fetchone()
                if (
                    row is None
                    or row["state"] != "issued"
                    or row["request_digest"] != digest
                ):
                    return False
                operation_id = int(row["operation_id"])
                if float(row["expires_at"]) <= now:
                    conn.execute(
                        "UPDATE tokens SET state = 'expired' WHERE token_hash = ? AND state = 'issued'",
                        (token_hash,),
                    )
                    conn.execute(
                        "UPDATE operations SET execution_state = 'expired' WHERE operation_id = ?",
                        (operation_id,),
                    )
                    return False
                updated = conn.execute(
                    """UPDATE tokens SET state = 'consumed', consumed_at = ?
                       WHERE token_hash = ? AND state = 'issued'
                         AND request_digest = ? AND expires_at > ?""",
                    (now, token_hash, digest, now),
                )
                if updated.rowcount != 1:
                    return False
                conn.execute(
                    "UPDATE operations SET execution_state = 'consumed' WHERE operation_id = ?",
                    (operation_id,),
                )
                return True
        except sqlite3.Error as exc:
            raise LedgerError(
                "could not atomically consume authorisation token"
            ) from exc

    def operations(
        self,
        task_id: str | None = None,
        *,
        tenant: str | None = None,
    ) -> tuple[dict[str, object], ...]:
        """Return diagnostic history, scoped by authenticated tenant when filtered.

        A task identifier is not globally unique. Filtering by task therefore
        requires both tenant and task ID. Omitting both is reserved for a trusted
        ledger administrator reading the complete database history.
        """
        if task_id is not None:
            if not isinstance(task_id, str) or not task_id:
                raise ValueError("task_id must be a non-empty string")
            if not isinstance(tenant, str) or not tenant:
                raise ValueError(
                    "tenant is required when filtering operation history by task_id"
                )
        elif tenant is not None and (not isinstance(tenant, str) or not tenant):
            raise ValueError("tenant must be a non-empty string")

        conn = self._connect()
        try:
            select = (
                "SELECT operation_id, cap_id, tenant, task_scope, task_id, action, "
                "request_digest, decision, checks_json, execution_state, created_at "
                "FROM operations"
            )
            if task_id is not None:
                rows = conn.execute(
                    select + " WHERE task_scope = ? ORDER BY operation_id",
                    (task_scope_key(tenant, task_id),),
                ).fetchall()
            elif tenant is not None:
                rows = conn.execute(
                    select + " WHERE tenant = ? ORDER BY operation_id",
                    (tenant,),
                ).fetchall()
            else:
                rows = conn.execute(select + " ORDER BY operation_id").fetchall()
            result = []
            for row in rows:
                tenant_value = str(row["tenant"])
                task_value = str(row["task_id"])
                stored_scope = str(row["task_scope"])
                expected_scope = task_scope_key(tenant_value, task_value)
                if not hmac.compare_digest(stored_scope, expected_scope):
                    raise LedgerError(
                        "operation history tenant/task scope failed integrity verification"
                    )
                result.append(
                    {
                        "operation_id": int(row["operation_id"]),
                        "cap_id": str(row["cap_id"]),
                        "tenant": tenant_value,
                        "task_id": task_value,
                        "action": str(row["action"]),
                        "request_digest": str(row["request_digest"]),
                        "decision": str(row["decision"]),
                        "checks": tuple(json.loads(row["checks_json"])),
                        "execution_state": str(row["execution_state"]),
                        "created_at": float(row["created_at"]),
                    }
                )
            return tuple(result)
        except sqlite3.Error as exc:
            raise LedgerError("could not read operation history") from exc
        finally:
            conn.close()


__all__ = [
    "CapabilityConflict",
    "LedgerError",
    "LedgerState",
    "OperationLedger",
    "SQLiteOperationLedger",
    "task_scope_key",
]
