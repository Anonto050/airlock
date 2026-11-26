"""FROZEN ORACLE: an independent reading of PROFILE N1 (accept / reject and the rejection code).

It shares no code with `airlock_ncj` and does NOT use `json`: it has its own RFC 8259 tokenizer (recursive descent, capped at 400
levels). Its sha256 is pinned in eval/fuzz/ORACLE.sha256 and checked by a test; a change needs a
deliberate pin update in review (see eval/fuzz/README.md). Returns "ok", "AIRLOCK_CANON_DUP" or "AIRLOCK_CANON_INVALID".

Rejection precedence when a message has several violations. PROFILE section 2 (N1) says a receiver rejects with
`AIRLOCK_CANON_INVALID` "unless stated otherwise" and gives `AIRLOCK_CANON_DUP` for duplicate member names ("In every
object, two members whose names are equal, or equal after ASCII-lowercasing, MUST cause rejection with
AIRLOCK_CANON_DUP"; envelope objects: two names mapping to one field). N1 does not rank a duplicate against another
violation in the same message. This oracle fixes one deterministic order (the single left-to-right pass a streaming
receiver performs). It was chosen to be the order NCJ implements (PROFILE does not decide it, so there is no
independent ground truth for this one point); WP-D recommends writing it into N1 (docs-dev/contract-requests/wp-d.md):
  P0 byte cap, BOM, UTF-8 validity: INVALID.
  P1 one pass in document order: lexical errors, NaN/Infinity, N1.3 number rules (at the number), and, when an object
     closes (inner objects first), its members left to right: a duplicate (DUP), then a non-local `$ref` (N1.5).
     The first violation decides.
  P2 whole tree: nesting depth > 32 (N1.4) and lone surrogates (N1.2): INVALID.
  P3/P4 the message envelope, then each submessage in order: a non-ASCII member name (N1.6) INVALID, two names for one
     envelope field DUP (member order); `submessages` shape and the 256 cap (N1.4) INVALID.
So an input that has both a number violation and a duplicate is INVALID if the number comes first in the document or
the duplicate is only visible at an envelope level; it is DUP if an object holding the duplicate closes first.
"""
from __future__ import annotations

INVALID, DUP = "AIRLOCK_CANON_INVALID", "AIRLOCK_CANON_DUP"
MAX_SAFE = 2 ** 53 - 1
ENVELOPE = {"messagetype", "message_type", "format", "subformat", "content", "label", "submessages"}
FIELD = {"message_type": "messagetype"}
CAP_BYTES, MAX_SUBS, MAX_DEPTH = 1 << 20, 256, 32
WS = " \t\n\r"
ESC = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


class _Stop(Exception):
    """The first violation in precedence order; `code` is the rejection code."""

    def __init__(self, code: str = INVALID) -> None:
        super().__init__(code)
        self.code = code


_Lex = _Stop      # a lexical error is an INVALID stop


class _Obj:
    __slots__ = ("pairs",)

    def __init__(self) -> None:
        self.pairs: list[tuple[str, object]] = []


class _Num:
    __slots__ = ("lexeme", "integral")

    def __init__(self, lexeme: str, integral: bool) -> None:
        self.lexeme, self.integral = lexeme, integral


def _alower(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


class _Parser:
    def __init__(self, text: str) -> None:
        self.s, self.i, self.n = text, 0, len(text)
        self.dup = False
        self.bad = False            # a non-lexical N1 violation seen in the tree

    def ws(self) -> None:
        while self.i < self.n and self.s[self.i] in WS:
            self.i += 1

    def string(self) -> str:
        s, i = self.s, self.i + 1
        out: list[str] = []
        while True:
            if i >= self.n:
                raise _Lex
            c = s[i]
            if c == '"':
                self.i = i + 1
                break
            if ord(c) < 0x20:
                raise _Lex
            if c == "\\":
                i += 1
                if i >= self.n:
                    raise _Lex
                e = s[i]
                if e in ESC:
                    out.append(ESC[e])
                elif e == "u":
                    h = s[i + 1:i + 5]
                    if len(h) != 4 or any(x not in "0123456789abcdefABCDEF" for x in h):
                        raise _Lex
                    out.append(chr(int(h, 16)))
                    i += 4
                else:
                    raise _Lex
            else:
                out.append(c)
            i += 1
        # combine escaped surrogate pairs; any remaining surrogate code point is lone (N1.2)
        res, k = [], 0
        while k < len(out):
            c = out[k]
            if "\ud800" <= c <= "\udbff" and k + 1 < len(out) and "\udc00" <= out[k + 1] <= "\udfff":
                res.append(chr(0x10000 + ((ord(c) - 0xD800) << 10) + (ord(out[k + 1]) - 0xDC00)))
                k += 2
                continue
            if "\ud800" <= c <= "\udfff":
                self.bad = True
            res.append(c)
            k += 1
        return "".join(res)

    def number(self) -> _Num:
        s, i, start = self.s, self.i, self.i
        if i < self.n and s[i] == "-":
            i += 1
        if i >= self.n or not s[i].isascii() or not s[i].isdigit():
            raise _Lex
        if s[i] == "0":
            i += 1
        else:
            while i < self.n and s[i] in "0123456789":
                i += 1
        integral = True
        if i < self.n and s[i] == ".":
            integral, i = False, i + 1
            j = i
            while i < self.n and s[i] in "0123456789":
                i += 1
            if i == j:
                raise _Lex
        if i < self.n and s[i] in "eE":
            integral, i = False, i + 1
            if i < self.n and s[i] in "+-":
                i += 1
            j = i
            while i < self.n and s[i] in "0123456789":
                i += 1
            if i == j:
                raise _Lex
        self.i = i
        lex = s[start:i]
        if integral:
            if abs(int(lex)) > MAX_SAFE:
                raise _Stop(INVALID)
        else:
            v = float(lex)
            if v in (float("inf"), float("-inf")):
                raise _Stop(INVALID)
            if v == int(v) and MAX_SAFE < abs(v) < 1e21:
                raise _Stop(INVALID)
        return _Num(lex, integral)

    @staticmethod
    def close(obj: _Obj) -> None:
        """Evaluated when an object closes (so inner objects first), members left to right (P1)."""
        seen = set()
        for k, x in obj.pairs:
            low = _alower(k)
            if low in seen:
                raise _Stop(DUP)
            if low == "$ref" and not (isinstance(x, str) and x.startswith("#")):
                raise _Stop(INVALID)
            seen.add(low)

    def value(self, depth: int = 1):
        """Recursive descent. Nesting beyond 400 is rejected as INVALID without looking for duplicates (it is far past
        the N1.4 limit of 32, and the oracle must not depend on the interpreter's recursion limit)."""
        if depth > 400:
            raise _Lex
        self.ws()
        if self.i >= self.n:
            raise _Lex
        c = self.s[self.i]
        if c == "{":
            self.i += 1
            obj = _Obj()
            self.ws()
            if self.i < self.n and self.s[self.i] == "}":
                self.i += 1
                return obj
            while True:
                self.ws()
                if self.i >= self.n or self.s[self.i] != '"':
                    raise _Lex
                key = self.string()
                self.ws()
                if self.i >= self.n or self.s[self.i] != ":":
                    raise _Lex
                self.i += 1
                obj.pairs.append((key, self.value(depth + 1)))
                self.ws()
                if self.i < self.n and self.s[self.i] == ",":
                    self.i += 1
                    continue
                if self.i < self.n and self.s[self.i] == "}":
                    self.i += 1
                    self.close(obj)
                    return obj
                raise _Lex
        if c == "[":
            self.i += 1
            arr: list = []
            self.ws()
            if self.i < self.n and self.s[self.i] == "]":
                self.i += 1
                return arr
            while True:
                arr.append(self.value(depth + 1))
                self.ws()
                if self.i < self.n and self.s[self.i] == ",":
                    self.i += 1
                    continue
                if self.i < self.n and self.s[self.i] == "]":
                    self.i += 1
                    return arr
                raise _Lex
        if c == '"':
            return self.string()
        if c == "-" or ("0" <= c <= "9"):
            return self.number()
        for lit, val in (("true", True), ("false", False), ("null", None)):
            if self.s.startswith(lit, self.i):
                self.i += len(lit)
                return val
        raise _Lex


def _parse(text: str):
    p = _Parser(text)
    root = p.value()
    p.ws()
    if p.i != p.n:
        raise _Lex
    return p, root


def _walk(p: _Parser, root) -> None:
    """P2, whole tree: nesting depth > 32 and lone surrogates (both INVALID; their relative order is irrelevant)."""
    stack = [(root, 1)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, (_Obj, list)) and d > MAX_DEPTH:
            raise _Stop(INVALID)
        if isinstance(v, _Obj):
            stack.extend((x, d + 1) for _, x in v.pairs)
        elif isinstance(v, list):
            stack.extend((x, d + 1) for x in v)
    if p.bad:
        raise _Stop(INVALID)


def _envelope(obj: _Obj) -> None:
    """P3, one envelope object: members in order; non-ASCII name INVALID (N1.6); two names, one field DUP."""
    seen = set()
    for k, _ in obj.pairs:
        if not k.isascii():
            raise _Stop(INVALID)
        low = _alower(k)
        f = FIELD.get(low, low)
        if f in seen:
            raise _Stop(DUP)
        seen.add(f)


def verdict(raw: bytes) -> str:
    try:
        if len(raw) > CAP_BYTES or raw.startswith(b"\xef\xbb\xbf"):
            return INVALID
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return INVALID
        p, root = _parse(text)                       # P1: document-order pass
        if not isinstance(root, _Obj):
            return INVALID
        _walk(p, root)                               # P2
        _envelope(root)                              # P3 + P4: the message, then each submessage in order
        subs = next((v for k, v in root.pairs if _alower(k) == "submessages"), None)
        if subs is not None:
            if not isinstance(subs, list) or len(subs) > MAX_SUBS:
                return INVALID
            for sm in subs:
                if not isinstance(sm, _Obj):
                    return INVALID
                _envelope(sm)
        return "ok"
    except _Stop as e:
        return e.code
