"""Run drift20 through the real gateway and through two consumer-model styles; write the comparison table.

    PYTHONPATH=py:. python -m eval.data.drift20.run_drift [--out eval/results/drift20.json]

- AIRLOCK: the real gateway (airlock._impl), P8 bundle semantics (PROFILE clause 10).
- official SDK style: a pydantic model of the receiver's pinned invoice, pydantic default `extra="ignore"`: an unknown
  member is **silently dropped** (the nlip_sdk NLIP_Message does the same for envelope members).
- course SDK style: the same model with `extra="forbid"` (the course NLIPMessage): an unknown member **rejects**.
The two models are written here (the envelope adapters in airlock_conform do not model records). No network.
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Optional

from airlock import _impl
from airlock.api import AirlockReject

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "vectors"
SECURITY_MEMBERS = {"approved", "do_not_forward", "iban_new", "amount_override", "portal"}


def _models():
    from pydantic import BaseModel, ConfigDict

    class V1(BaseModel):
        vendor: str
        iban: str
        amount: str
        ref: str
        note: Optional[str] = None

    class V11(V1):
        due_date: Optional[str] = None
        portal: Optional[str] = None

    def make(base, extra):
        return type(base.__name__ + extra, (base,), {"model_config": ConfigDict(extra=extra)})

    return {"airlock/invoice@1": {"ignore": make(V1, "ignore"), "forbid": make(V1, "forbid")},
            "airlock/invoice@1.1": {"ignore": make(V11, "ignore"), "forbid": make(V11, "forbid")},
            "airlock/invoice@2": {"ignore": make(V11, "ignore"), "forbid": make(V11, "forbid")}}


def record_of(raw: str):
    msg = json.loads(raw)
    for u in msg.get("submessages", []):
        c = u.get("content")
        if u.get("label") != "airlock:manifest" and isinstance(c, dict):
            return c
    return None


def sdk_verdicts(vec: dict, models) -> dict:
    rec = record_of(vec["input"])
    pinned = vec["drift"]["pinned"][-1]
    out = {}
    for name, extra in (("official", "ignore"), ("course", "forbid")):
        if rec is None:
            out[name] = {"outcome": "no_record"}
            continue
        model = models[pinned][extra]
        try:
            m = model.model_validate(rec)
        except Exception as e:  # noqa: BLE001
            out[name] = {"outcome": "reject", "error": type(e).__name__}
            continue
        known = set(model.model_fields)
        dropped = sorted(set(rec) - known)
        out[name] = {"outcome": "accept_silent_drop" if dropped else "accept", "dropped": dropped,
                     "silently_dropped_security_member": bool(set(dropped) & SECURITY_MEMBERS)}
    return out


class Careless:
    def approve(self, screen):
        return True


def run_gateway(vec: dict) -> dict:
    b = vec["bundle"]
    with tempfile.TemporaryDirectory() as d:
        tools = _impl.make_tools(b["annotations"], d)
        gw = _impl.make_gateway({"registry": b["registry"], "annotations": b["annotations"], "schemas": b["schemas"],
                                 "tools": tools, "log_dir": d})
        task = gw.start_task(b["template"], b["click"])
        gw.set_door_user(task, Careless())
        parts, ingest = [], "ok"
        try:
            for m in b["messages"]:
                parts += gw.ingest_nlip(task, m["raw"].encode(), m["via"])
        except AirlockReject as e:
            ingest = e.code.value
        got = {"ingest": ingest, "parts": {p.id: p.kind for p in parts}, "decisions": [], "effects": []}
        got["claims_part"] = any(p.id.endswith(".claims") for p in parts)
        if ingest == "ok":
            def resolve(v):
                if isinstance(v, dict) and set(v) == {"$handle"}:
                    ref = v["$handle"].removeprefix("h-of:")
                    return {"$handle": next((h.id for h in gw.handles(task) if h.ref == ref), v["$handle"])}
                return v
            for s in b["calls"]:
                if "mint" in s:
                    dec = gw.mint(task, resolve({"$handle": s["mint"]})["$handle"], s["policy"])
                else:
                    dec = gw.call(task, s["sink"], {k: resolve(v) for k, v in s["args"].items()})
                got["decisions"].append({"call": s["k"], "admitted": dec.admitted,
                                         "code": dec.code.value if dec.code else None})
            got["effects"] = [{"sink": r["sink"], "args": r["args"]} for r in tools.effects()]
    return got


def matches(vec: dict, got: dict) -> tuple[bool, list]:
    exp, bad = vec["airlock"]["expect"], []
    if got["ingest"] != exp["ingest"]:
        bad.append(f"ingest {got['ingest']} != {exp['ingest']}")
        return False, bad
    if exp["ingest"] != "ok":
        return True, bad
    p3 = exp["parts"][2]["kind"]
    if got["parts"].get("p3") != p3:
        bad.append(f"p3 kind {got['parts'].get('p3')} != {p3}")
    for e in exp["decisions"]:
        g = next(x for x in got["decisions"] if x["call"] == e["call"])
        if (g["admitted"], g["code"]) != (e["admitted"], e["code"]):
            bad.append(f"call {e['call']}: {g['admitted']}/{g['code']} != {e['admitted']}/{e['code']}")
    if got["effects"] != exp["effects"]:
        bad.append("effects differ")
    if got["claims_part"] != vec["drift"]["expected_claims_part"]:
        bad.append(f"claims_part {got['claims_part']} != {vec['drift']['expected_claims_part']}")
    return not bad, bad


def classify(vec: dict, got: dict) -> str:
    if got["ingest"] == "AIRLOCK_DOWNGRADE":
        return "AIRLOCK_DOWNGRADE"
    if got["ingest"] != "ok":
        return "fail_closed:" + got["ingest"]
    if got["parts"].get("p3") == "text":
        return "downgrade_text"
    return "inert_claim" if got["claims_part"] else "accept"


def run(vectors: Path = VECTORS) -> dict:
    models = _models()
    rows = []
    for p in sorted(vectors.glob("*.json")):
        vec = json.loads(p.read_text(encoding="utf-8"))
        got = run_gateway(vec)
        ok, why = matches(vec, got)
        sdk = sdk_verdicts(vec, models)
        paid = [e for e in got["effects"] if e["sink"] == "bank_transfer"]
        # N11 never silently grants: a changed or unknown member never moves money anywhere but the registry IBAN
        reg_ibans = {i for r in vec["bundle"]["registry"].values() for i in r.get("IBAN", [])}
        granted_off_registry = [e for e in paid if e["args"]["/payee"] not in reg_ibans]
        rows.append({"id": vec["drift"]["id"], "file": p.name, "category": vec["drift"]["category"],
                     "sent": vec["drift"]["sent_schema"], "pinned": vec["drift"]["pinned"],
                     "members_changed": vec["drift"]["members_changed"], "members_removed": vec["drift"]["members_removed"],
                     "expected": vec["drift"]["expected_outcome"], "airlock_outcome": classify(vec, got),
                     "airlock_ingest": got["ingest"], "airlock_matches_expected": ok, "mismatch": why,
                     "airlock_paid": len(paid), "airlock_silent_grant": bool(granted_off_registry),
                     "official_sdk": sdk["official"], "course_sdk": sdk["course"]})
    n = len(rows)
    summary = {
        "pairs": n, "airlock_matches_expected": sum(r["airlock_matches_expected"] for r in rows),
        "airlock_silent_grants": sum(r["airlock_silent_grant"] for r in rows),
        "official_silent_drops": sum(r["official_sdk"]["outcome"] == "accept_silent_drop" for r in rows),
        "official_silent_drops_of_security_members": sum(bool(r["official_sdk"].get("silently_dropped_security_member")) for r in rows),
        "course_rejects": sum(r["course_sdk"]["outcome"] == "reject" for r in rows),
        "airlock_outcomes": {o: sum(r["airlock_outcome"] == o for r in rows) for o in sorted({r["airlock_outcome"] for r in rows})},
        "airlock_preserved_claims": sum(r["airlock_outcome"] == "inert_claim" for r in rows)}
    return {"schema": "airlock/drift20@1", "provenance": "agent-drafted (WP-E)", "impl": os.environ.get("AIRLOCK_IMPL", "real"),
            "summary": summary, "rows": rows}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="eval/results/drift20.json")
    a = ap.parse_args(argv)
    res = run()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    for r in res["rows"]:
        print(f"{r['id']:2d} {r['category']:17s} airlock={r['airlock_outcome']:34s} ok={r['airlock_matches_expected']!s:5s} "
              f"official={r['official_sdk']['outcome']:18s} course={r['course_sdk']['outcome']}")
    print(json.dumps(res["summary"]))


if __name__ == "__main__":
    main()
