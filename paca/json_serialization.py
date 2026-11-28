"""Stable Python JSON serialization for internal PACA++ records and bindings.

This preserves the repository's existing sorted, compact JSON representation. It is
not RFC 8785 canonicalization; protocol messages must use paca.contracts.canonical.
"""

import json


def stable_json_text(value: object) -> str:
    """Serialize a JSON-compatible value using the repository's stable text format."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def stable_json_bytes(value: object) -> bytes:
    """Return the UTF-8 bytes of stable_json_text without changing its representation."""
    return stable_json_text(value).encode("utf-8")
