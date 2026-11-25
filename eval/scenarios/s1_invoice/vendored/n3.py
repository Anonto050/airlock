"""PROFILE N3/N4/N11 digests, mirroring `airlock_ncj.digest` (WP-A) for use before the merge.
JCS here is exact for the scenario data (strings, integers, booleans, objects with ASCII keys, arrays)."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def jcs(v: Any) -> bytes:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    return sha256_hex(value.encode("utf-8")) if isinstance(value, str) else sha256_hex(jcs(value))


def order_digest(entries) -> str:
    rows = sorted([[i, lab.lower(), d] for i, lab, d in entries], key=lambda r: r[0])
    return sha256_hex(jcs(rows))


def schema_digest(schemas: dict) -> str:
    return sha256_hex(jcs(dict(schemas)))
