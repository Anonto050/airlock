"""RFC 8785 JSON Canonicalization Scheme (JCS), stdlib only.

`jcs(value) -> bytes` serialises a JSON value (dict / list / str / int / float / bool / None) as:
- objects with members sorted by the UTF-16 code units of their names, no whitespace;
- strings with the minimal ECMAScript `JSON.stringify` escaping (`"`, `\\`, and U+0000..U+001F, using
  `\\b \\t \\n \\f \\r` where they exist and lowercase `\\u00xx` otherwise); everything else literal UTF-8;
- numbers in the ECMAScript `Number.prototype.toString` form (shortest round-trip digits; `-0` -> `0`).

Integers outside the I-JSON range (+-(2**53 - 1)) and non-finite floats are refused (ValueError), because
their JCS form is not portable. Lone surrogates in strings are refused for the same reason.
"""
from __future__ import annotations

import math
from typing import Any

MAX_SAFE_INT = 2**53 - 1

_SHORT = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def _str(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if o in _SHORT:
            out.append(_SHORT[o])
        elif o < 0x20:
            out.append(f"\\u{o:04x}")
        elif 0xD800 <= o <= 0xDFFF:
            raise ValueError("lone surrogate in string")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def es_number(x: float | int) -> str:
    """ECMAScript Number::toString for a finite double (RFC 8785 §3.2.2.3)."""
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        if abs(x) > MAX_SAFE_INT:
            raise ValueError("integer outside the I-JSON range")
        return str(x)
    if not math.isfinite(x):
        raise ValueError("non-finite number")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))                     # shortest round-trip repr (same digits as ECMAScript)
    mant, _, exp = r.partition("e")
    e = int(exp) if exp else 0
    ip, _, fp = mant.partition(".")
    digits = (ip + fp).lstrip("0")
    # n = position of the decimal point relative to the start of `digits`
    lead_zeros = len(ip + fp) - len((ip + fp).lstrip("0"))
    n = len(ip) - lead_zeros + e
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e2 = n - 1
        es = ("+" if e2 >= 0 else "-") + str(abs(e2))
        s = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + es
    return sign + s


def _ser(v: Any, out: list[str]) -> None:
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, str):
        out.append(_str(v))
    elif isinstance(v, (int, float)):
        out.append(es_number(v))
    elif isinstance(v, dict):
        out.append("{")
        keys = list(v.keys())
        for k in keys:
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
        keys.sort(key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        for i, k in enumerate(keys):
            if i:
                out.append(",")
            out.append(_str(k))
            out.append(":")
            _ser(v[k], out)
        out.append("}")
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, item in enumerate(v):
            if i:
                out.append(",")
            _ser(item, out)
        out.append("]")
    else:
        raise TypeError(f"not a JSON value: {type(v).__name__}")


def jcs(value: Any) -> bytes:
    """RFC 8785 canonical bytes of a JSON value."""
    out: list[str] = []
    _ser(value, out)
    return "".join(out).encode("utf-8")
