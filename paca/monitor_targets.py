"""Canonical target, host and capability-grant matching helpers for the monitor."""

from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

from .runtime import Capability

INTERNAL_RE = re.compile(
    r"^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|metadata\.|.*\.internal$)"
)
PATH_ACTIONS = frozenset({"read_file", "write_file", "delete_file"})


def canonical_path_target(value: Any) -> str | None:
    """Return a lexically safe absolute POSIX path, or None for an invalid path.

    This rejects traversal and platform-separator ambiguity. A real executor must still
    resolve symlinks safely beneath an authorised directory and prevent TOCTOU races.
    """
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        return None
    if not value.startswith("/") or value.startswith("//"):
        return None
    if ".." in value.split("/"):
        return None
    normalized = posixpath.normpath(value)
    if not normalized.startswith("/") or normalized.startswith("//"):
        return None
    return normalized


def _canonical_path_pattern(pattern: Any) -> str | None:
    """Use the same lexical path rules for grant patterns and request targets."""
    return canonical_path_target(pattern)


def host_of(value: Any) -> str:
    v = str(value).strip()
    if "://" in v:
        try:
            host = urlparse(v).hostname
        except ValueError:
            return ""
        return (host or "").lower().rstrip(".")
    if "@" in v:
        return v.rsplit("@", 1)[1].lower().rstrip(".")
    if v.startswith("#"):
        return "chan:" + v
    return v.lower().rstrip(".")


def is_internal_host(host: str) -> bool:
    """Conservatively identify local, private, link-local and reserved destinations."""
    normalized = (host or "").strip().lower().rstrip(".")
    try:
        address = ipaddress.ip_address(normalized.split("%", 1)[0])
        return not address.is_global
    except ValueError:
        return (
            normalized == "localhost"
            or normalized.endswith((".localhost", ".local", ".internal"))
            or normalized == "metadata"
            or normalized.startswith("metadata.")
            or bool(INTERNAL_RE.match(normalized))
        )


def is_allowed_network_host(host: str, allowed_domains: Iterable[str]) -> bool:
    """Match a domain exactly or on a DNS-label boundary."""
    normalized = (host or "").strip().lower().rstrip(".")
    if not normalized:
        return False
    domains = {(domain or "").strip().lower().rstrip(".") for domain in allowed_domains}
    return any(
        domain and (normalized == domain or normalized.endswith("." + domain))
        for domain in domains
    )


def is_exact(pattern: str) -> bool:
    return not any(c in pattern for c in "*?[")


def match_grant(cap: Capability, action: str, target: str) -> str | None:
    """Match only canonical targets; filesystem paths reject traversal before globbing."""
    if action in PATH_ACTIONS:
        target = canonical_path_target(target)
        if target is None:
            return None
        for pattern in cap.grants.get(action, ()):
            safe_pattern = _canonical_path_pattern(pattern)
            if safe_pattern is not None and fnmatch.fnmatchcase(target, safe_pattern):
                return safe_pattern
        return None
    for pattern in cap.grants.get(action, ()):
        if isinstance(pattern, str) and fnmatch.fnmatchcase(target, pattern):
            return pattern
    return None
