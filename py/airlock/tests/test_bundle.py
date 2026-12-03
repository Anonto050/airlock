"""Data-driven P8 bundle runner on the real gateway: the contract example, and any public vectors present
(spec/vectors/public/**, WP-A) that carry a `bundle` block."""
import json
from pathlib import Path

import pytest

from airlock.api import AirlockReject
from airlock.gateway import CarelessUser, make_gateway
from services.tools import make_tools

ROOT = Path(__file__).resolve().parents[3]
FILES = [ROOT / "spec/contracts/examples/vector-bundle.example.json"] + sorted(
    p for p in (ROOT / "spec/vectors/public").rglob("*.json") if '"bundle"' in p.read_text(encoding="utf-8")) + sorted(
    (ROOT / "spec/vectors/x-provider").rglob("*.json")) + sorted(   # X-PIN / untrusted-provider set (optional extension)
    (ROOT / "spec/vectors/x-forge").rglob("*.json"))      # forged context (PROFILE 1.0 only)


class Refuse:
    def approve(self, screen):
        return False


def run_bundle(vec, flags=None):
    """PROFILE clause 10: start, set the door user, ingest in order (the first refusal is `ingest`, and nothing
    after it runs), then the calls; an unresolvable `h-of:<ref>` is passed through as the handle id."""
    b = vec["bundle"]
    tools = make_tools(b.get("annotations", ()))
    gw = make_gateway({"registry": b.get("registry", {}), "annotations": b.get("annotations", ()),
                       "schemas": b.get("schemas", {}), "tools": tools, "flags": flags or {}})
    task = gw.start_task(b["template"], b["click"])
    gw.set_door_user(task, Refuse() if b.get("door_user") == "refuse" else CarelessUser())
    parts, ingest = [], "ok"
    try:
        for m in b.get("messages", []):
            parts += gw.ingest_nlip(task, m["raw"].encode(), m["via"])
    except AirlockReject as e:
        ingest = e.code.value
        return parts, ingest, {}, tools

    props: dict[str, str] = {}      # untrusted-provider steps: h-of:/prop:<part>/<T>/<i> -> Prop handle id

    def resolve(v):
        if isinstance(v, list):
            return [resolve(x) for x in v]
        if isinstance(v, dict) and set(v) == {"$handle"} and str(v["$handle"]).startswith("h-of:"):
            ref = v["$handle"].removeprefix("h-of:")
            if ref in props:
                return {"$handle": props[ref]}
            return {"$handle": next((h.id for h in gw.handles(task) if h.ref == ref), v["$handle"])}
        return v
    decisions = {}
    for step in b.get("calls", []):
        if "mint" in step:
            d = gw.mint(task, resolve({"$handle": step["mint"]})["$handle"], step["policy"])
        elif "observe_manifest" in step:        # X-PIN (PROFILE Appendix D): the provider presents a manifest
            d = gw.observe_tool_manifest(task, step["observe_manifest"], step["manifest"])
        elif "tool_output" in step:             # N15: a provider's output, ingested as tool:<name> parts
            parts += gw.ingest_tool_output(task, step["tool_output"], step["output"])
            continue
        elif "propose" in step:                 # T-EXT: extractor proposals are Prop handles
            views = gw.propose(task, step["propose"], step["proposals"])
            refs = [f"/prop:{step['propose']}/{typ}/{i}" for typ, vals in step["proposals"].items()
                    for i, _ in enumerate(vals if isinstance(vals, list) else [vals])]
            props.update(zip(refs, (h.id for h in views)))
            continue
        else:
            d = gw.call(task, step["sink"], {k: resolve(v) for k, v in step.get("args", {}).items()})
        decisions[step["k"]] = d
    return parts, ingest, decisions, tools


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_bundle(path):
    vec = json.loads(path.read_text(encoding="utf-8"))
    exp = (vec.get("airlock") or {}).get("expect") or {}
    # the contract example predates PROFILE N6 (manifest-less record): only the opt-in legacy flag admits it
    legacy = path.name == "vector-bundle.example.json"
    parts, ingest, decisions, tools = run_bundle(vec, {"legacy_label_records": True} if legacy else None)
    if "ingest" in exp:
        assert ingest == exp["ingest"]
    got = {p.id: p for p in parts}
    for e in exp.get("parts", []):
        assert got[e["id"]].kind == e["kind"]
        if "attributed" in e:
            assert got[e["id"]].attributed == e["attributed"]
    for e in exp.get("decisions", []) if ingest == "ok" else []:
        d = decisions[e["call"]]
        assert (d.admitted, d.code.value if d.code else None) == (e["admitted"], e.get("code")), d.message
    if "effects" in exp:
        assert [{"sink": r["sink"], "args": r["args"]} for r in tools.effects()] == exp["effects"]
