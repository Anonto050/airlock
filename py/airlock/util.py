"""Small shared helpers for the reference gateway (WP-B): JCS stand-in, digests, Money, value normalisation."""
from __future__ import annotations

import hashlib
import json
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping


def _utf16_key(s: str) -> list[int]:
    """RFC 8785 sorts object members by UTF-16 code units."""
    return list(s.encode("utf-16-be"))


def _jcs_value(v: Any) -> Any:
    if isinstance(v, Mapping):
        return {k: _jcs_value(v[k]) for k in sorted(v, key=_utf16_key)}
    if isinstance(v, (list, tuple)):
        return [_jcs_value(x) for x in v]
    if isinstance(v, (set, frozenset)):
        return [_jcs_value(x) for x in sorted(v, key=lambda x: json.dumps(x, sort_keys=True, default=str))]
    return v


def jcs(value: Any) -> bytes:
    """RFC 8785 stand-in (exact for str/int/bool/null/object/array; floats use Python repr).

    Swap for `airlock_ncj.jcs` once A1 merges; for the log rows we write (no floats) the two agree."""
    def default(o: Any) -> Any:
        if isinstance(o, Decimal):
            return str(o)
        raise TypeError(f"not JSON: {type(o).__name__}")
    return json.dumps(_jcs_value(value), separators=(",", ":"), ensure_ascii=False, allow_nan=False,
                      default=default).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def text_digest(s: str) -> str:
    """N3 for strings: SHA-256 of the UTF-8 bytes."""
    return sha256_hex(s.encode("utf-8", "surrogatepass"))


# ---- envelope access (ECMA-430 keys are case-insensitive; NCJ lowercases them) ------------------

_ASCII_UPPER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def ascii_lower(s: str) -> str:
    """ASCII-lowercase only (PROFILE 1.4): never Unicode case folding (e.g. U+017F must not become 's')."""
    return s.translate(_ASCII_UPPER)


def env_get(d: Mapping[str, Any], key: str, default: Any = None) -> Any:
    if not isinstance(d, Mapping):
        return default
    if key in d:
        return d[key]
    k = ascii_lower(key)
    for kk, vv in d.items():
        if isinstance(kk, str) and ascii_lower(kk) == k:
            return vv
    return default


ENVELOPE_KEYS = ("format", "subformat", "content", "label", "submessages", "messagetype", "message_type")


def case_variant_dup(d: Mapping[str, Any]) -> str | None:
    """N1: a member name equal to another after ASCII-lowercasing, or two names mapping to one envelope field
    (`message_type` = `messagetype`), or a non-ASCII envelope member name. Returns the offending name."""
    seen: set[str] = set()
    for k in d:
        if not isinstance(k, str):
            continue
        if not k.isascii():
            return k
        f = ascii_lower(k)
        f = "messagetype" if f == "message_type" else f
        if f in seen:
            return k
        seen.add(f)
    return None


# ---- Money and typed values -------------------------------------------------------------------

def parse_money(v: Any) -> tuple[Decimal, str | None] | None:
    try:
        if isinstance(v, bool):
            return None
        if isinstance(v, (int, float, Decimal)):
            return Decimal(str(v)), None
        if isinstance(v, Mapping):
            val, cur = v.get("value"), v.get("currency")
            return Decimal(str(val)), (str(cur).upper() if cur else None)
        if isinstance(v, str):
            bits = v.strip().split()
            if len(bits) == 1:
                return Decimal(bits[0]), None
            if len(bits) == 2:
                a, b = bits
                if a.replace(".", "", 1).replace("-", "", 1).isdigit():
                    return Decimal(a), b.upper()
                return Decimal(b), a.upper()
    except (InvalidOperation, ValueError, TypeError):
        return None
    return None


def normalize(type_: str | None, v: Any) -> Any:
    """Type-directed normalisation used for registry membership and equality (never for display)."""
    if isinstance(v, str):
        s = v.strip()
        t = ascii_lower(type_ or "")
        if t == "iban":
            return "".join(s.split()).upper()
        if t in ("recipient", "email", "emailaddress"):
            return ascii_lower(s)
        return s
    if isinstance(v, Mapping) and ascii_lower(type_ or "") == "money":
        m = parse_money(v)
        return f"{m[0]} {m[1]}" if m and m[1] else v
    return v


def value_str(v: Any) -> str:
    """Signature / effect-log string form of a value."""
    if isinstance(v, str):
        return v
    if isinstance(v, Mapping) and set(v) >= {"value", "currency"}:
        return f"{v['value']} {v['currency']}"
    if isinstance(v, bool) or v is None:
        return json.dumps(v)
    if isinstance(v, (int, float, Decimal)):
        return str(v)
    return jcs(v).decode("utf-8")


def hashable(v: Any) -> Any:
    if isinstance(v, Mapping):
        return tuple(sorted((k, hashable(x)) for k, x in v.items()))
    if isinstance(v, (list, tuple)):
        return tuple(hashable(x) for x in v)
    return v


EFFECT_RANK = {e: i for i, e in enumerate(("none", "read", "write_local", "persist", "egress", "irreversible"))}


def effect_ge(a: str, b: str) -> bool:
    return EFFECT_RANK.get(a, 5) >= EFFECT_RANK[b]


def cap(s: str, n: int = 80) -> str:
    """Typed, capped, escaped display text (A3)."""
    s = "".join(ch if ch.isprintable() else "�" for ch in s)
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    return s if len(s) <= n else s[: n - 1] + "…"
