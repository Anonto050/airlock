"""FROZEN ORACLE: an independent, deliberately naive reading of PROFILE N1 (accept / reject, plus the DUP class).

It shares no code with `airlock_ncj`. It is part of the fixed evaluator and is never edited by an automatic process
(see docs-dev/fuzz-ratchet.md). Returns "ok", "AIRLOCK_CANON_DUP" or "AIRLOCK_CANON_INVALID".
"""
from __future__ import annotations

import json

MAX_SAFE = 2 ** 53 - 1
ENVELOPE = {"messagetype", "message_type", "format", "subformat", "content", "label", "submessages"}
FIELD = {"message_type": "messagetype"}
CAP_BYTES, MAX_SUBS, MAX_DEPTH = 1 << 20, 256, 32


class _Bad(Exception):
    def __init__(self, code: str) -> None:
        self.code = code


def _alower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _surrogate(s: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _pairs(pairs, is_env_candidate=True):
    seen = set()
    for k, _ in pairs:
        if _surrogate(k):
            raise _Bad("AIRLOCK_CANON_INVALID")
        key = _alower(k)
        if key in seen:
            raise _Bad("AIRLOCK_CANON_DUP")
        seen.add(key)
    return _Obj(pairs)


class _Obj(dict):
    def __init__(self, pairs):
        super().__init__(pairs)
        self.pairs = list(pairs)


def _int(s: str):
    v = int(s)
    if abs(v) > MAX_SAFE:
        raise _Bad("AIRLOCK_CANON_INVALID")
    return v


def _float(s: str):
    v = float(s)
    if v in (float("inf"), float("-inf")):
        raise _Bad("AIRLOCK_CANON_INVALID")
    if v == int(v) and MAX_SAFE < abs(v) < 1e21:
        raise _Bad("AIRLOCK_CANON_INVALID")
    return v


def _const(s: str):
    raise _Bad("AIRLOCK_CANON_INVALID")


def _depth(v, d=1) -> int:
    """Depth of the deepest container (object or array); the message object is depth 1; scalars add nothing."""
    kids = v.values() if isinstance(v, dict) else v if isinstance(v, list) else None
    if kids is None:
        return d - 1
    return max([d] + [_depth(x, d + 1) for x in kids])


def _walk(v):
    if isinstance(v, str) and _surrogate(v):
        raise _Bad("AIRLOCK_CANON_INVALID")
    if isinstance(v, dict):
        for k, x in v.items():
            if _alower(k) == "$ref" and not (isinstance(x, str) and x.startswith("#")):
                raise _Bad("AIRLOCK_CANON_INVALID")
            _walk(x)
    elif isinstance(v, list):
        for x in v:
            _walk(x)


def _envelope(obj: dict) -> None:
    seen = set()
    for k, _ in obj.pairs:
        if not k.isascii():
            raise _Bad("AIRLOCK_CANON_INVALID")
        low = _alower(k)
        if low in ENVELOPE:
            f = FIELD.get(low, low)
            if f in seen:
                raise _Bad("AIRLOCK_CANON_DUP")
            seen.add(f)


def verdict(raw: bytes) -> str:
    try:
        if len(raw) > CAP_BYTES or raw.startswith(b"\xef\xbb\xbf"):
            raise _Bad("AIRLOCK_CANON_INVALID")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _Bad("AIRLOCK_CANON_INVALID")
        try:
            v = json.loads(text, object_pairs_hook=_pairs, parse_int=_int, parse_float=_float, parse_constant=_const)
        except _Bad:
            raise
        except (ValueError, RecursionError):
            raise _Bad("AIRLOCK_CANON_INVALID")
        if not isinstance(v, dict):
            raise _Bad("AIRLOCK_CANON_INVALID")
        _walk(v)
        if _depth(v) > MAX_DEPTH:
            raise _Bad("AIRLOCK_CANON_INVALID")
        envs = [v]
        subs = None
        for k in v:
            if _alower(k) == "submessages":
                subs = v[k]
        if subs is not None:
            if not isinstance(subs, list) or len(subs) > MAX_SUBS or not all(isinstance(s, dict) for s in subs):
                raise _Bad("AIRLOCK_CANON_INVALID")
            envs += subs
        for e in envs:
            _envelope(e)
        return "ok"
    except _Bad as b:
        return b.code
