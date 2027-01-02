"""Durable local replay receipts for lifecycle effect authorization.

SQLite provides restart-safe, single-host coordination for cooperating processes.
This ledger is not a distributed consensus service and is not a destination commit
receipt. It records that a request digest has been claimed before effect execution.
"""

from __future__ import annotations  # noqa: I001 - standard-library-only import block

import contextlib
import math
import os
import re
import sqlite3
import stat
import urllib.parse


_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class LifecycleLedgerError(RuntimeError):
    """Durable lifecycle receipt storage failed or exhausted its safe capacity."""


class SQLiteLifecycleEffectLedger:
    """Append-only, file-backed one-use effect-digest ledger for one host.

    The unique digest constraint and BEGIN IMMEDIATE serialize claims across
    cooperating processes. Records are never evicted: deleting a receipt could
    make an old authorization replayable after restart. Capacity exhaustion
    therefore fails closed. Protect the database and parent directory with
    service-account ACLs; this class is not a host isolation boundary.
    """

    def __init__(
        self,
        database: str | os.PathLike[str],
        *,
        max_receipts: int = 100_000,
        timeout: float = 10.0,
    ) -> None:
        raw = os.fspath(database)
        if raw == ":memory:" or not raw:
            raise ValueError(
                "lifecycle replay ledger requires a file-backed SQLite database"
            )
        if (
            isinstance(max_receipts, bool)
            or not isinstance(max_receipts, int)
            or not 128 <= max_receipts <= 1_000_000
        ):
            raise ValueError("max_receipts must be between 128 and 1000000")
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a positive finite number")
        self.database = os.path.abspath(os.path.expanduser(raw))
        self.max_receipts = max_receipts
        self.timeout = float(timeout)
        os.makedirs(os.path.dirname(self.database), exist_ok=True)
        self._prepare_database_file()
        self._initialise()


    def _prepare_database_file(self) -> None:
        """Create the ledger file securely once; later opens must never recreate it."""
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.database, flags, 0o600)
        except FileExistsError:
            try:
                if not stat.S_ISREG(os.lstat(self.database).st_mode):
                    raise LifecycleLedgerError(
                        "lifecycle replay ledger path is not a regular file"
                    )
            except OSError as exc:
                raise LifecycleLedgerError(
                    "could not inspect lifecycle replay ledger file"
                ) from exc
        except OSError as exc:
            raise LifecycleLedgerError(
                "could not securely create lifecycle replay ledger file"
            ) from exc
        else:
            os.close(descriptor)
        try:
            os.chmod(self.database, 0o600)
        except OSError as exc:
            if os.name == "posix":
                raise LifecycleLedgerError(
                    "could not restrict lifecycle replay ledger file permissions"
                ) from exc

    def _connect(self) -> sqlite3.Connection:
        uri = f"file:{urllib.parse.quote(self.database, safe='/')}?mode=rw"
        connection = sqlite3.connect(
            uri,
            uri=True,
            timeout=self.timeout,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout={int(self.timeout * 1000)}")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def _initialise(self) -> None:
        try:
            with contextlib.closing(self._connect()) as connection:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("BEGIN IMMEDIATE")
                try:
                    connection.execute(
                        "CREATE TABLE IF NOT EXISTS paca_lifecycle_effect_receipts ("
                        "request_digest TEXT PRIMARY KEY NOT NULL,"
                        "session_id TEXT NOT NULL,"
                        "action TEXT NOT NULL,"
                        "claimed_at REAL NOT NULL,"
                        "CHECK(length(request_digest)=64))"
                    )
                    connection.commit()
                except Exception:
                    connection.rollback()
                    raise
            with contextlib.suppress(OSError):
                # Non-POSIX filesystems require deployment ACLs.
                os.chmod(self.database, 0o600)
        except sqlite3.Error as exc:
            raise LifecycleLedgerError(
                "could not initialize lifecycle replay ledger"
            ) from exc

    def claim(
        self,
        *,
        digest: str,
        session_id: str,
        action: str,
        created_at: float,
    ) -> bool:
        """Atomically claim a digest; return False if it was already claimed."""
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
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
            with contextlib.closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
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
                            "durable lifecycle replay ledger capacity is exhausted"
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
        except sqlite3.Error as exc:
            raise LifecycleLedgerError("durable lifecycle replay claim failed") from exc

    def receipt_count(self) -> int:
        """Return the number of retained one-use receipts."""
        try:
            with contextlib.closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT COUNT(*) AS receipt_count "
                    "FROM paca_lifecycle_effect_receipts"
                ).fetchone()
                return int(row["receipt_count"])
        except sqlite3.Error as exc:
            raise LifecycleLedgerError(
                "could not read lifecycle replay ledger"
            ) from exc


__all__ = [
    "LifecycleLedgerError",
    "SQLiteLifecycleEffectLedger",
]
