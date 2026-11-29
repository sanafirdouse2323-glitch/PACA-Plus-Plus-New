from __future__ import annotations

import hashlib
import sqlite3

import pytest

import paca.memory
import paca.memory_store
import paca.unix_broker
import paca.unix_broker_protocol
from paca.ledger import LedgerError, SQLiteOperationLedger
from paca.ledger_schema import create_operation_ledger_schema


def test_memory_store_extraction_preserves_legacy_imports_and_immutability(tmp_path):
    assert paca.memory.MemoryIntegrityError is paca.memory_store.MemoryIntegrityError
    assert (
        paca.memory.SQLiteMemoryValueStore is paca.memory_store.SQLiteMemoryValueStore
    )
    assert paca.memory.canonical_value_bytes is paca.memory_store.canonical_value_bytes

    value = {"z": [3, 2, 1], "a": "value"}
    encoded = paca.memory_store.canonical_value_bytes(value)
    digest = hashlib.sha256(encoded).hexdigest()
    store = paca.memory.SQLiteMemoryValueStore(tmp_path / "values.sqlite3")
    store.put_if_absent("object-1", "version-1", value, digest)
    assert store.get("object-1", "version-1") == (value, digest)

    changed = {"a": "different"}
    changed_digest = hashlib.sha256(
        paca.memory_store.canonical_value_bytes(changed)
    ).hexdigest()
    with pytest.raises(paca.memory.MemoryIntegrityError, match="immutable"):
        store.put_if_absent("object-1", "version-1", changed, changed_digest)
    assert store.get("object-1", "version-1") == (value, digest)
    with pytest.raises(TypeError, match="JSON-serialisable"):
        paca.memory_store.canonical_value_bytes({"not-finite": float("nan")})


def test_unix_protocol_extraction_preserves_strict_frame_and_session_contract():
    assert (
        paca.unix_broker.BrokerTransportError
        is paca.unix_broker_protocol.BrokerTransportError
    )
    assert paca.unix_broker._decode_object is paca.unix_broker_protocol._decode_object
    assert paca.unix_broker._encode_frame is paca.unix_broker_protocol._encode_frame
    assert paca.unix_broker._session_wire is paca.unix_broker_protocol._session_wire
    assert (
        paca.unix_broker._session_from_wire
        is paca.unix_broker_protocol._session_from_wire
    )

    binding = paca.unix_broker.PeerBinding(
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
    assert (
        paca.unix_broker_protocol._session_from_wire(
            paca.unix_broker_protocol._session_wire(session)
        )
        == session
    )
    frame = paca.unix_broker_protocol._encode_frame({"ok": True, "value": "safe"}, 1024)
    assert frame.endswith(b"\n")
    assert paca.unix_broker_protocol._decode_object(frame[:-1]) == {
        "ok": True,
        "value": "safe",
    }
    with pytest.raises(paca.unix_broker.BrokerTransportError, match="invalid_json"):
        paca.unix_broker_protocol._decode_object(
            b'{"operation":"read","operation":"write"}'
        )
    with pytest.raises(
        paca.unix_broker.BrokerTransportError, match="request_must_be_object"
    ):
        paca.unix_broker_protocol._decode_object(b"[]")
    with pytest.raises(paca.unix_broker.BrokerTransportError, match="frame_too_large"):
        paca.unix_broker_protocol._encode_frame({"payload": "too large"}, 2)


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
            create_operation_ledger_schema(legacy)
            SQLiteOperationLedger._validate_scope_schema(legacy)
        row = legacy.execute("SELECT task_id, strikes FROM task_state").fetchone()
        assert tuple(row) == ("shared-task", 2)
    finally:
        legacy.close()
