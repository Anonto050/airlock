"""N3 digests: content addresses, not integrity.

- a string's digest is SHA-256 of the decoded string's UTF-8 bytes;
- any other JSON value's digest is SHA-256 of its JCS bytes (RFC 8785).
Both are spelled "sha256:" + 64 lowercase hex digits.
"""
from __future__ import annotations

import hashlib
from typing import Any

from airlock_ncj.jcs import jcs


def sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    if isinstance(value, str):
        return sha256_hex(value.encode("utf-8"))
    return sha256_hex(jcs(value))


def order_digest(entries: list[tuple[int, str, str]]) -> str:
    """N4: digest over the listed parts' (idx, label, digest) in ascending idx order.
    Labels are lowercased (N1). Spelled as digest(JCS([[idx, label, digest], ...]))."""
    rows = sorted([[i, lab.lower(), d] for i, lab, d in entries], key=lambda r: r[0])
    return sha256_hex(jcs(rows))


def schema_digest(schemas: dict[str, Any]) -> str:
    """N11: digest of the JCS object {schema id: schema document} over the referenced schemas."""
    return sha256_hex(jcs(dict(schemas)))
