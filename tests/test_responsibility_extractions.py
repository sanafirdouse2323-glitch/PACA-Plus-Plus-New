from __future__ import annotations

import hashlib
import sqlite3

import pytest

from paca import memory as memory_compat
from paca import unix_broker as broker_compat
from paca.contracts.broker import BrokerSessionContext
from paca.ledger import LedgerError, SQLiteOperationLedger
from paca.ledger_schema import initialize_operation_ledger_schema
from paca.memory_store import (
    MemoryIntegrityError as StoreIntegrityError,
    SQLiteMemoryValueStore as Store,
    canonical_value_bytes as store_canonical_value_bytes,
)
from paca.unix_broker import PeerBinding
from paca.unix_broker_protocol import (
    BrokerTransportError as ProtocolTransportError,
    _decode_object as decode_object,
    _encode_frame as encode_frame,
    _session_from_wire as session_from_wire,
    _session_wire as session_wire,
)


def test_memory_store_extraction_preserves_legacy_imports_and_immutability(tmp_path):
    assert memory_compat.MemoryIntegrityError is StoreIntegrityError
    assert memory_compat.SQLiteMemoryValueStore is Store
    assert memory_compat.canonical_value_bytes is store_canonical_value_bytes

    value = {"z": [3, 2, 1], "a": "value"}
    encoded = store_canonical_value_bytes(value)
    digest = hashlib.sha256(encoded).hexdigest()
    store = memory_compat.SQLiteMemoryValueStore(tmp_path / "values.sqlite3")
    store.put_if_absent("object-1", "version-1", value, digest)
    assert store.get("object-1", "version-1") == (value, digest)

    changed = {"a": "different"}
    changed_digest = hashlib.sha256(store_canonical_value_bytes(changed)).hexdigest()
    with pytest.raises(memory_compat.MemoryIntegrityError, match="immutable"):
        store.put_if_absent("object-1", "version-1", changed, changed_digest)
    assert store.get("object-1", "version-1") == (value, digest)
    with pytest.raises(TypeError, match="JSON-serialisable"):
        store_canonical_value_bytes({"not-finite": float("nan")})


def test_unix_protocol_extraction_preserves_strict_frame_and_session_contract():
    assert broker_compat.BrokerTransportError is ProtocolTransportError
    assert broker_compat._decode_object is decode_object
    assert broker_compat._encode_frame is encode_frame
    assert broker_compat._session_wire is session_wire
    assert broker_compat._session_from_wire is session_from_wire

    binding = PeerBinding(
        uid=1000,
        issuer="issuer",
        key_id="key-1",
        audience="local-broker",
        principal_id="principal",
        workload_id="worker",
        tenant_id="tenant-a",
        task_id="task-a",
        purpose="test",
    )
    session = binding.session(pid=1234, uid=1000, gid=1000)
    assert session_from_wire(session_wire(session)) == session
    frame = encode_frame({"ok": True, "value": "safe"}, 1024)
    assert frame.endswith(b"\n")
    assert decode_object(frame[:-1]) == {"ok": True, "value": "safe"}
    with pytest.raises(broker_compat.BrokerTransportError, match="invalid_json"):
        decode_object(b'{"operation":"read","operation":"write"}')
    with pytest.raises(broker_compat.BrokerTransportError, match="request_must_be_object"):
        decode_object(b"[]")
    with pytest.raises(broker_compat.BrokerTransportError, match="frame_too_large"):
        encode_frame({"payload": "too large"}, 2)


def test_ledger_schema_extraction_keeps_safe_migration_and_legacy_guard(tmp_path):
    database = tmp_path / "ledger.sqlite3"
    ledger = SQLiteOperationLedger(database)
    connection = ledger._connect()
    try:
        version = connection.execute(
            "SELECT value FROM ledger_meta WHERE key='schema_version'"
        ).fetchone()
        assert version["value"] == "3"
        SQLiteOperationLedger._validate_scope_schema(connection)
    finally:
        connection.close()

    legacy_path = tmp_path / "legacy.sqlite3"
    legacy = sqlite3.connect(str(legacy_path), isolation_level=None)
    legacy.row_factory = sqlite3.Row
    try:
        legacy.execute(
            "CREATE TABLE task_state (task_id TEXT PRIMARY KEY, strikes INTEGER NOT NULL)"
        )
        legacy.execute(
            "INSERT INTO task_state(task_id, strikes) VALUES('shared-task', 2)"
        )
        with pytest.raises(LedgerError, match="legacy or inconsistent"):
            initialize_operation_ledger_schema(legacy, error_factory=LedgerError)
        row = legacy.execute(
            "SELECT task_id, strikes FROM task_state"
        ).fetchone()
        assert tuple(row) == ("shared-task", 2)
    finally:
        legacy.close()
