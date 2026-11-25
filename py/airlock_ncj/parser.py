"""NCJ: the AIRLOCK canonical parser (PROFILE N1-N3). Stdlib only.

`Parser().parse(raw)` either rejects the bytes with `AIRLOCK_CANON_DUP` / `AIRLOCK_CANON_INVALID`, or returns the
normalised value and its canonical bytes (JCS with lowercase envelope keys). `parse(canonical) == parse(raw)`
for every accepted input (C1), and `canonical` is a fixpoint: `parse(canonical).canonical == canonical`.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any

from airlock.api import CanonResult, DenyCode
from airlock_ncj.digest import digest as _digest
from airlock_ncj.jcs import MAX_SAFE_INT, jcs

ENVELOPE_KEYS = ("messagetype", "format", "subformat", "content", "label", "submessages")
ENVELOPE_ALIASES = {"message_type": "messagetype"}      # course-SDK spelling; one field (N1)
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def ascii_lower(s: str) -> str:
    """Case folding used by N1: ASCII A-Z -> a-z only (deterministic across languages)."""
    return s.translate(_ASCII_LOWER)


@dataclass(frozen=True)
class Limits:
    max_bytes: int = 1 << 20          # 1 MiB byte cap
    max_depth: int = 32               # nesting depth of arrays/objects; the message object is depth 1
    max_submessages: int = 256


class _Reject(Exception):
    def __init__(self, code: DenyCode, detail: str) -> None:
        super().__init__(detail)
        self.code, self.detail = code, detail


def _invalid(detail: str) -> _Reject:
    return _Reject(DenyCode.AIRLOCK_CANON_INVALID, detail)


def _dup(detail: str) -> _Reject:
    return _Reject(DenyCode.AIRLOCK_CANON_DUP, detail)


def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict:
    out: dict[str, Any] = {}
    folded: dict[str, str] = {}
    for k, v in pairs:
        if k in out:
            raise _dup(f"duplicate key {k!r}")
        fk = ascii_lower(k)
        if fk in folded:
            raise _dup(f"case-variant duplicate keys {folded[fk]!r} and {k!r}")
        if fk == "$ref" and not (isinstance(v, str) and v.startswith("#")):
            raise _invalid(f"remote or non-local $ref {v!r}")
        folded[fk] = k
        out[k] = v
    return out


def _parse_constant(name: str) -> Any:
    raise _invalid(f"{name} is not I-JSON")


def _parse_int(s: str) -> int:
    try:
        v = int(s)
    except ValueError as e:
        raise _invalid(f"integer literal: {e}") from None
    if abs(v) > MAX_SAFE_INT:
        raise _invalid("integer outside the I-JSON range +-(2**53-1)")
    return v


def _parse_float(s: str) -> float:
    v = float(s)
    if not math.isfinite(v):
        raise _invalid(f"number {s!r} overflows IEEE 754 double")
    if v == int(v) and MAX_SAFE_INT < abs(v) < 1e21:
        # its JCS form would be a bare integer outside the I-JSON range
        raise _invalid("integer-valued number outside the I-JSON range +-(2**53-1)")
    return v


def _check(value: Any, depth: int, limits: Limits) -> None:
    """Depth limit and lone surrogates (escaped \\uD800 survives json.loads)."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise _invalid("lone surrogate in string") from None
        return
    if isinstance(value, (dict, list)):
        if depth > limits.max_depth:
            raise _invalid(f"nesting depth exceeds {limits.max_depth}")
        items = value.items() if isinstance(value, dict) else enumerate(value)
        for k, v in items:
            if isinstance(k, str):
                _check(k, depth, limits)
            _check(v, depth + 1, limits)


def _normalise_envelope(obj: dict, where: str) -> dict:
    out: dict[str, Any] = {}
    for k, v in obj.items():
        if not k.isascii():
            # Unicode case folding maps e.g. "ſubmessages" (U+017F) to an envelope field in some SDKs (casefold)
            # but not in others: a part-boundary smuggling differential. Envelope names are ASCII only.
            raise _invalid(f"{where}: non-ASCII envelope member name {k!r}")
        nk = ascii_lower(k)
        nk = ENVELOPE_ALIASES.get(nk, nk)
        if nk in out:
            raise _dup(f"{where}: {k!r} names the same envelope field as another key")
        if nk == "format" and isinstance(v, str):
            v = ascii_lower(v)
        elif nk == "messagetype" and isinstance(v, str) and ascii_lower(v) == "control":
            v = "control"
        elif nk == "label" and isinstance(v, str) and ascii_lower(v).startswith("airlock:"):
            v = ascii_lower(v)
        out[nk] = v
    return out


class Parser:
    """`airlock_ncj.Parser` implements `airlock.api.CanonParser`."""

    def __init__(self, limits: Limits | None = None) -> None:
        self.limits = limits or Limits()

    def parse(self, raw: bytes) -> CanonResult:
        try:
            value = self._parse(raw)
            canonical = jcs(value)
        except _Reject as r:
            return CanonResult(False, None, None, r.code, r.detail)
        except (ValueError, TypeError) as e:          # e.g. a JCS refusal not caught earlier
            return CanonResult(False, None, None, DenyCode.AIRLOCK_CANON_INVALID, str(e))
        return CanonResult(True, value, canonical, None)

    def _parse(self, raw: bytes) -> dict:
        lim = self.limits
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if len(raw) > lim.max_bytes:
            raise _invalid(f"message exceeds the byte cap of {lim.max_bytes}")
        if raw.startswith(b"\xef\xbb\xbf"):
            raise _invalid("byte order mark")
        try:
            text = raw.decode("utf-8", "strict")
        except UnicodeDecodeError as e:
            raise _invalid(f"not UTF-8: {e.reason}") from None
        try:
            value = json.loads(text, object_pairs_hook=_pairs_hook, parse_constant=_parse_constant,
                               parse_int=_parse_int, parse_float=_parse_float)
        except _Reject:
            raise
        except RecursionError:
            raise _invalid(f"nesting depth exceeds {lim.max_depth}") from None
        except ValueError as e:
            raise _invalid(f"not JSON: {e}") from None
        if not isinstance(value, dict):
            raise _invalid("an NLIP message must be a JSON object")
        _check(value, 1, lim)
        msg = _normalise_envelope(value, "$")
        subs = msg.get("submessages")
        if subs is not None:
            if not isinstance(subs, list):
                raise _invalid("submessages must be an array")
            if len(subs) > lim.max_submessages:
                raise _invalid(f"more than {lim.max_submessages} submessages")
            norm = []
            for i, s in enumerate(subs):
                if not isinstance(s, dict):
                    raise _invalid(f"submessages[{i}] is not an object")
                norm.append(_normalise_envelope(s, f"submessages[{i}]"))
            msg["submessages"] = norm
        return msg

    def digest(self, value: Any) -> str:
        return _digest(value)


def make_canon_parser() -> Parser:
    return Parser()
