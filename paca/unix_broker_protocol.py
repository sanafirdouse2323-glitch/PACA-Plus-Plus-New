"""Strict JSON framing and session wire codec for the local broker transport.

This module contains pure protocol encoding/decoding only. Peer authentication,
socket lifecycle, request limits and mediator dispatch remain in :mod:`paca.unix_broker`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .contracts.broker import BrokerSessionContext


class BrokerTransportError(RuntimeError):
    """A local broker transport or session exchange failed."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_non_finite(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not permitted: {value}")


def _decode_object(frame: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            frame.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise BrokerTransportError("invalid_json") from exc
    if not isinstance(value, dict):
        raise BrokerTransportError("request_must_be_object")
    return value


def _encode_frame(value: Mapping[str, Any], max_bytes: int) -> bytes:
    try:
        encoded = json.dumps(
            dict(value),
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise BrokerTransportError("response_not_json") from exc
    if len(encoded) > max_bytes:
        raise BrokerTransportError("frame_too_large")
    return encoded + b"\n"


def _session_wire(session: BrokerSessionContext) -> dict[str, str]:
    return {
        "session_id": session.session_id,
        "issuer": session.issuer,
        "key_id": session.key_id,
        "audience": session.audience,
        "channel_binding_digest": session.channel_binding_digest,
        "principal_id": session.principal_id,
        "workload_id": session.workload_id,
        "tenant_id": session.tenant_id,
        "task_id": session.task_id,
        "purpose": session.purpose,
        "principal_kind": session.principal_kind,
    }


def _session_from_wire(value: Any) -> BrokerSessionContext:
    if not isinstance(value, dict):
        raise BrokerTransportError("invalid_session")
    try:
        return BrokerSessionContext(**value)
    except (TypeError, ValueError) as exc:
        raise BrokerTransportError("invalid_session") from exc
