import pytest

from paca.json_serialization import stable_json_bytes, stable_json_text


def test_stable_json_text_and_bytes_preserve_compact_sorted_unicode_format() -> None:
    value = {"z": 3, "a": "café", "nested": {"b": True, "a": None}}
    expected = '{"a":"café","nested":{"a":null,"b":true},"z":3}'

    assert stable_json_text(value) == expected
    assert stable_json_bytes(value) == expected.encode("utf-8")


def test_stable_json_rejects_non_finite_numbers() -> None:
    with pytest.raises(ValueError):
        stable_json_text({"not_json": float("nan")})
