"""Immutable SQLite memory values and canonical JSON encoding.

This module owns value bytes only. Lineage metadata, authority checks, policy,
revocation and the order of metadata/value persistence remain in :mod:`paca.memory`.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any


class MemoryIntegrityError(RuntimeError):
    """Stored value bytes do not match the immutable lineage digest."""


def canonical_value_bytes(value: Any) -> bytes:
    """Canonical JSON encoding for the reference value backend.

    Only JSON values are accepted. Non-finite floats, non-string mapping keys and
    arbitrary Python objects fail closed rather than being pickled or executed.
    """
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise TypeError("memory values must be finite, JSON-serialisable data") from exc


class SQLiteMemoryValueStore:
    """Immutable, file-backed memory values kept apart from lineage metadata."""

    def __init__(
        self,
        database: str | os.PathLike[str],
        *,
        timeout: float = 10.0,
    ) -> None:
        raw = os.fspath(database)
        if raw == ":memory:" or not raw:
            raise ValueError("durable memory requires a file-backed SQLite database")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.database = Path(raw).expanduser().resolve()
        self.timeout = float(timeout)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS memory_store_meta "
                "(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
            )
            row = connection.execute(
                "SELECT value FROM memory_store_meta WHERE key='schema_version'"
            ).fetchone()
            version = int(row["value"]) if row else 0
            if version > 1:
                raise MemoryIntegrityError(
                    "memory value-store schema is newer than this package"
                )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS memory_values ("
                "object_id TEXT NOT NULL,"
                "version_id TEXT NOT NULL,"
                "payload_json TEXT NOT NULL,"
                "content_digest TEXT NOT NULL,"
                "PRIMARY KEY(object_id,version_id))"
            )
            if version < 1:
                connection.execute(
                    "INSERT INTO memory_store_meta(key,value) VALUES('schema_version','1')"
                )
        with contextlib.suppress(OSError):
            os.chmod(self.database, 0o600)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self.database),
            timeout=self.timeout,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout={int(self.timeout * 1000)}")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def put_if_absent(
        self,
        object_id: str,
        version_id: str,
        value: Any,
        content_digest: str,
    ) -> None:
        encoded = canonical_value_bytes(value).decode("utf-8")
        calculated = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(calculated, content_digest):
            raise MemoryIntegrityError(
                "caller-supplied content digest does not match the value"
            )
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT payload_json,content_digest FROM memory_values "
                    "WHERE object_id=? AND version_id=?",
                    (object_id, version_id),
                ).fetchone()
                if existing is not None:
                    if (
                        existing["payload_json"] != encoded
                        or existing["content_digest"] != content_digest
                    ):
                        raise MemoryIntegrityError(
                            "memory object/version is immutable and already has different bytes"
                        )
                    connection.commit()
                    return
                connection.execute(
                    "INSERT INTO memory_values(object_id,version_id,payload_json,content_digest) "
                    "VALUES(?,?,?,?)",
                    (object_id, version_id, encoded, content_digest),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def get(self, object_id: str, version_id: str) -> tuple[Any, str] | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT payload_json,content_digest FROM memory_values "
                "WHERE object_id=? AND version_id=?",
                (object_id, version_id),
            ).fetchone()
        if row is None:
            return None
        try:
            value = json.loads(row["payload_json"])
            if canonical_value_bytes(value).decode("utf-8") != row["payload_json"]:
                raise MemoryIntegrityError("stored memory payload is not canonical")
            return value, row["content_digest"]
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise MemoryIntegrityError(
                "stored memory payload is not valid canonical JSON"
            ) from exc
