"""LLM adapter helpers (B8): the typed handle table and handle-enum tool schemas.

Peer content goes only into tool/data roles; the model picks handle ids instead of typing values.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from airlock.annotations import parse as parse_annotation


def render_handle_table(gateway: Any, task: str) -> str:
    rows = ["id | shape | type | value (claimed) | origin | mint"]
    shape = {"Text": "○", "Prop": "◇", "Cand": "△", "Trust": "□"}
    for h in gateway.handles(task):
        rows.append(f"{h.id} | {shape.get(h.kind, '?')} {h.kind} | {h.type} | {h.display} | {h.origin} | "
                    f"{'|'.join(h.mintable_by) or '-'}")
    return "\n".join(rows)


def tool_schemas(gateway: Any, task: str, annotations: Sequence[Mapping[str, Any]]) -> list[dict]:
    """OpenAI-style function schemas where every authority parameter is an enum of handle ids of its type."""
    views = gateway.handles(task)
    out = []
    for a in annotations:
        spec = parse_annotation(a)
        props: dict[str, Any] = {}
        for name, node in ((a.get("inputSchema") or {}).get("properties") or {}).items():
            al = spec.auth.get(name)
            if al is None:
                props[name] = {k: v for k, v in node.items() if not k.startswith("x-")}
                continue
            ids = sorted(v.id for v in views if al.type is None or v.type == al.type)
            ref = {"type": "object", "properties": {"$handle": {"type": "string", "enum": ids}},
                   "required": ["$handle"], "additionalProperties": False}
            props[name] = {"type": "array", "items": ref} if al.multiplicity == "set" else ref
        out.append({"type": "function", "function": {"name": a["name"], "description": a.get("description", ""),
                                                     "parameters": {"type": "object", "properties": props}}})
    return out
