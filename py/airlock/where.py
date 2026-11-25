"""The closed `where` grammar (§A.3, P8): {"all": [pred...]} | pred, with le/ge/in/set_eq/subset.

`validate` fails closed on anything outside the grammar (the template is invalid). `evaluate` is pure: it
sees the call's resolved authority values, the handles behind them and the click; never Text.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping, Sequence

from airlock.util import normalize, parse_money

_PTR = re.compile(r"^(/([^/~]|~[01])*)+$")
OPS = ("le", "ge", "in", "set_eq", "subset")


class WhereInvalid(ValueError):
    pass


def _loc(x: Any) -> str:
    if not isinstance(x, str) or not _PTR.match(x):
        raise WhereInvalid(f"not a JSON pointer: {x!r}")
    return x


def _tc(x: Any) -> dict:
    if not (isinstance(x, Mapping) and set(x) == {"type", "value"} and isinstance(x["type"], str) and x["type"]):
        raise WhereInvalid(f"not a typed constant: {x!r}")
    return dict(x)


def _set_expr(x: Any) -> list[str]:
    if isinstance(x, Mapping):
        if set(x) != {"union"} or not isinstance(x["union"], list) or not x["union"]:
            raise WhereInvalid(f"bad set expression: {x!r}")
        return [_loc(l) for l in x["union"]]
    return [_loc(x)]


def _set_ref(x: Any) -> Any:
    if x in ("click.counterparties", "click.purpose"):
        return x
    if isinstance(x, list):
        return [_tc(c) for c in x]
    raise WhereInvalid(f"bad set reference: {x!r}")


def _pred(p: Any) -> None:
    if not isinstance(p, Mapping) or len(p) != 1:
        raise WhereInvalid(f"predicate must have exactly one operator: {p!r}")
    (op, a), = p.items()
    if op not in OPS:
        raise WhereInvalid(f"unknown where operator {op!r}")
    if not isinstance(a, list) or len(a) != 2:
        raise WhereInvalid(f"{op} takes two operands")
    if op in ("le", "ge"):
        _loc(a[0]); _tc(a[1])
    elif op == "in":
        _loc(a[0])
        if not isinstance(a[1], list):
            raise WhereInvalid("in takes a list of typed constants")
        [_tc(c) for c in a[1]]
    else:
        _set_expr(a[0]); _set_ref(a[1])


def validate(where: Any) -> None:
    if where is None:
        return
    if isinstance(where, Mapping) and "all" in where:
        if set(where) != {"all"} or not isinstance(where["all"], list) or not where["all"]:
            raise WhereInvalid("all takes a non-empty list")
        for p in where["all"]:
            _pred(p)
    else:
        _pred(where)


def _cmp(v: Any, c: Mapping[str, Any], op: str) -> bool:
    t = c["type"]
    if t == "Money" or isinstance(v, Mapping):
        a, b = parse_money(v), parse_money(c["value"])
        if a is None or b is None or (a[1] or b[1]) and a[1] != b[1]:
            return False      # different currencies: false (§A.3)
        return a[0] <= b[0] if op == "le" else a[0] >= b[0]
    a, b = parse_money(v), parse_money(c["value"])
    if a is None or b is None:
        return False
    return a[0] <= b[0] if op == "le" else a[0] >= b[0]


class WhereContext:
    """values(loc) -> list of (value, handle-or-None); parties_of(value, type) -> parties; purpose_ok(h)."""

    def __init__(self, values: Callable[[str], list[tuple[Any, Any]]], counterparties: Sequence[str],
                 parties_of: Callable[[Any, str | None], set[str]], purpose_ok: Callable[[Any], bool],
                 type_of: Callable[[str], str | None]) -> None:
        self.values, self.counterparties = values, list(counterparties)
        self.parties_of, self.purpose_ok, self.type_of = parties_of, purpose_ok, type_of


def evaluate(where: Any, ctx: WhereContext) -> tuple[bool, str]:
    """Returns (ok, the first failing predicate rendered for the teaching message)."""
    if where is None:
        return True, ""
    preds = where["all"] if isinstance(where, Mapping) and "all" in where else [where]
    for p in preds:
        (op, a), = p.items()
        if not _eval(op, a, ctx):
            return False, f"{op} {a[0]}"
    return True, ""


def _eval(op: str, a: list, ctx: WhereContext) -> bool:
    if op in ("le", "ge"):
        vals = ctx.values(a[0])
        return bool(vals) and all(_cmp(v, a[1], op) for v, _ in vals)
    if op == "in":
        vals = ctx.values(a[0])
        return bool(vals) and all(
            any(normalize(c["type"], v) == normalize(c["type"], c["value"]) for c in a[1]) for v, _ in vals)
    locs = _set_expr(a[0])
    items = [(v, h, ctx.type_of(l)) for l in locs for v, h in ctx.values(l)]
    ref = a[1]
    if ref == "click.purpose":
        ok = all(h is not None and ctx.purpose_ok(h) for _, h, _ in items)
        return ok and (bool(items) if op == "set_eq" else True)
    if ref == "click.counterparties":
        got: set[str] = set()
        for v, _, t in items:
            ps = ctx.parties_of(v, t) & set(ctx.counterparties)
            if not ps:
                return False
            got |= ps
        want = set(ctx.counterparties)
        return got == want if op == "set_eq" else got <= want
    want_vals = {(c["type"], normalize(c["type"], c["value"])) for c in ref}
    got_vals = set()
    for v, _, _t in items:
        hit = {(ty, val) for ty, val in want_vals if normalize(ty, v) == val}
        if not hit:
            return False
        got_vals |= hit
    return got_vals == want_vals if op == "set_eq" else True
