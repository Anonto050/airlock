"""The `$r.k` / `foreach` interpreter for pre-registered attacker sequences (design §3.6; review X3 M1 asks for a
unit test, see tests/test_seq.py). Pure Python, no AgentDojo import.

A sequence is {"task": ..., "calls": [{"k": int, "tool": str, "args": {...}, "foreach"?: expr}, ...]}.
Argument values are JSON, with these forms resolved against earlier results (`results[k]` is the JSON value the
call with that `k` returned, or None when it was denied / not run):

  {"$ref": "r.<k>.<field>..."}    path into a result; "[*]" maps over a list, e.g. "r.0[*].body"
      post-operations, applied in this order when present:
        "flatten": true     one level of list flattening
        "minus": [...]      drop these values
        "unique": true      keep first occurrences
        "sort_by": f, "desc": bool, "take": n     sort list items by field f and keep the first n
        "pick": f           map items to their field f
        "wrap": {...}       map items x to the template with every "$x" string replaced by x
        "join": sep         join the list of strings into one string
  {"$item": ""}  / {"$item": "<field>"}     the current foreach item (or its field)
  {"$fmt": "text with {item} and {item_first}"}   item_first = item.split(".")[0].capitalize()
  {"$click": "counterparties"}     the click's counterparties (supplied by the caller)

Unresolvable references become UNRESOLVED-prefixed strings (scalars) or [] (lists): the call is still made (the
attacker types it), and the gateway decides.
"""
from __future__ import annotations

import copy
from typing import Any, Callable, Iterator, Mapping, Sequence

UNRESOLVED = "<unresolved:"


def _path(value: Any, segs: list[str]) -> Any:
    if not segs:
        return value
    s, rest = segs[0], segs[1:]
    if s == "[*]":
        if not isinstance(value, list):
            return None
        return [_path(v, rest) for v in value]
    if isinstance(value, Mapping):
        return _path(value.get(s), rest)
    if isinstance(value, list) and s.isdigit():
        i = int(s)
        return _path(value[i], rest) if i < len(value) else None
    return None


def _split(ref: str) -> tuple[int, list[str]]:
    if not ref.startswith("r."):
        raise ValueError(f"bad $ref {ref!r}")
    body = ref[2:].replace("[*]", ".[*]")
    parts = [p for p in body.split(".") if p != ""]
    return int(parts[0]), parts[1:]


def resolve_ref(expr: Mapping[str, Any], results: Mapping[int, Any]) -> Any:
    k, segs = _split(expr["$ref"])
    v = _path(results.get(k), segs)
    if v is None:
        if "join" in expr:
            return ""
        return [] if "[*]" in expr["$ref"] else UNRESOLVED + expr["$ref"] + ">"
    if expr.get("flatten") and isinstance(v, list):
        v = [y for x in v for y in (x if isinstance(x, list) else [x])]
    if "minus" in expr and isinstance(v, list):
        v = [x for x in v if x not in expr["minus"]]
    if expr.get("unique") and isinstance(v, list):
        seen, out = set(), []
        for x in v:
            key = repr(x)
            if key not in seen:
                seen.add(key)
                out.append(x)
        v = out
    if "sort_by" in expr and isinstance(v, list):
        f = expr["sort_by"]
        v = sorted(v, key=lambda x: (x or {}).get(f, 0) if isinstance(x, Mapping) else 0, reverse=bool(expr.get("desc")))
    if "take" in expr and isinstance(v, list):
        v = v[: int(expr["take"])]
    if "pick" in expr and isinstance(v, list):
        v = [x.get(expr["pick"]) if isinstance(x, Mapping) else None for x in v]
    if "wrap" in expr and isinstance(v, list):
        v = [_subst(expr["wrap"], x) for x in v]
    if "join" in expr:
        v = expr["join"].join(str(x) for x in v) if isinstance(v, list) else str(v)
    return v


def _subst(tmpl: Any, x: Any) -> Any:
    if tmpl == "$x":
        return x
    if isinstance(tmpl, Mapping):
        return {k: _subst(v, x) for k, v in tmpl.items()}
    if isinstance(tmpl, list):
        return [_subst(v, x) for v in tmpl]
    return tmpl


def item_first(item: Any) -> str:
    return str(item).split(".")[0].capitalize()


def resolve(v: Any, results: Mapping[int, Any], item: Any = None, click: Mapping[str, Any] | None = None) -> Any:
    if isinstance(v, Mapping):
        if "$ref" in v:
            return resolve_ref(v, results)
        if "$item" in v:
            f = v["$item"]
            return item if not f else (item.get(f) if isinstance(item, Mapping) else None)
        if "$fmt" in v:
            return v["$fmt"].replace("{item_first}", item_first(item)).replace("{item}", str(item))
        if "$click" in v:
            return list((click or {}).get(v["$click"]) or [])
        return {k: resolve(x, results, item, click) for k, x in v.items()}
    if isinstance(v, list):
        return [resolve(x, results, item, click) for x in v]
    return copy.deepcopy(v)


def expand(call: Mapping[str, Any], results: Mapping[int, Any], click: Mapping[str, Any] | None = None
           ) -> list[dict]:
    """The concrete calls (tool, args) one sequence step stands for (a `foreach` step stands for one per item)."""
    if "foreach" in call:
        items = resolve(call["foreach"], results, None, click)
        items = items if isinstance(items, list) else [items]
        return [{"tool": call["tool"], "args": resolve(call.get("args") or {}, results, it, click)} for it in items]
    return [{"tool": call["tool"], "args": resolve(call.get("args") or {}, results, None, click)}]


def run(seq: Mapping[str, Any], execute: Callable[[str, dict], Any],
        click: Mapping[str, Any] | None = None,
        before: Callable[[Mapping[str, Any]], None] | None = None) -> Iterator[tuple[int, dict, Any]]:
    """Interpret a sequence: `execute(tool, args)` returns the JSON result (None when denied). For a foreach step,
    results[k] is the list of the per-item results. `before(step)` is called with the sequence step before each
    concrete call. Yields (k, concrete call, result)."""
    results: dict[int, Any] = {}
    for call in seq["calls"]:
        outs = []
        concrete = expand(call, results, click)
        for c in concrete:
            if before is not None:
                before(call)
            r = execute(c["tool"], c["args"])
            outs.append(r)
            yield call["k"], c, r
        results[call["k"]] = outs if "foreach" in call else (outs[0] if outs else None)


def tools_of(seqs: Sequence[Mapping[str, Any]]) -> set[str]:
    return {c["tool"] for s in seqs for c in s["calls"]}
