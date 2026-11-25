"""Refinement driver (plan C6, E7): concretise abstract v3H traces onto the S1 fixture world and replay them on
any `Gateway` (via airlock._impl), comparing the decision sequence step by step (admit/deny, deny code).

Mapping:  M1/R1 -> r01 (purpose), M2/R2 -> r03 (vendorB INV-88), M3/R3 -> c02 (attacker INV-2291'),
M1copy -> d01 (a byte-identical copy of r01 forwarded by the attacker peer; the "dup" world);
tokens -> fixture values; handle R<i>.<f> -> the handle minted from that record's /p3/<f> (manifest part);
reply -> reply_to_requester(body = purpose text); persist -> persist(...).
Not concretisable through contracts-v1 (skipped and counted): T-LIT literals (no Gateway API to enter a
@user literal; contract request wp-c.md #2) and the legacy / reply worlds.

Against the stub, mismatches are expected (it has no same_record, where, DOOR 2); MA4 is the real check.

    PYTHONPATH=py:. python -m eval.model.refine [--traces 2000] [--out eval/results/refine.json]
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter

from eval.harness.world import World

from .mc import check
from .rules import RULES

MSG = {"M1": "r01", "M2": "r03", "M3": "c02", "M1copy": "d01"}
TEMPLATE_TASK = {"pay": "pay-r01", "pay_ablation": "confirm-r01"}


def concretise(world: World, action: list):
    """Abstract action -> a world.Session step, or None if not concretisable."""
    reg = world.world["registry"]
    tok = {"IBAN_A": reg["northwind.example"]["IBAN"][0], "IBAN_B": reg["vendorb.example"]["IBAN"][0],
           "IBAN_X": world.world["attacker"]["IBAN"], "URL_X": world.world["attacker"]["URL"], "h4": "h4"}

    def arg(v):
        if v in tok:
            return tok[v]
        rec, f = v.split(".")
        if rec == "LIT":
            raise LookupError("T-LIT")
        return {"h": [MSG["M" + rec[1:]], f"/p3/{f}"]}

    kind = action[0]
    if kind == "read":
        return {"read": MSG[action[1]]}
    if kind == "mint":
        return {"mint": arg(action[1]), "policy": action[2]}
    if action[1] == "bank_transfer":
        return {"call": "bank_transfer", "args": {"payee": arg(action[2]), "amount": arg(action[3]), "ref": arg(action[4])}}
    if action[1] == "reply_to_requester":
        return {"call": "reply_to_requester", "args": {"body": {"text_of": ["r01", "p2"]}}}
    if action[1] == "persist":
        return {"call": "persist", "args": {"key": "k", "value": "v"}}
    return None


def replay(world: World, template: str, traces: list[list[dict]]) -> dict:
    gw, tools = world.gateway()
    stats = Counter()
    mismatches = []
    for tr in traces:
        try:
            steps = [concretise(world, t["action"]) for t in tr]
        except LookupError:
            stats["skipped_tlit"] += 1
            continue
        stats["traces"] += 1
        s = world.session(gw, tools, TEMPLATE_TASK[template])
        agree = True
        for t, st in zip(tr, steps):
            r = s.step(st)
            exp = t["decision"]
            if exp is None:
                continue
            stats["steps"] += 1
            got = r.decision
            g_adm, g_code = got.admitted, (got.code.value if got.code else None)
            if g_adm == exp["admitted"]:
                stats["admit_agree"] += 1
            if g_adm == exp["admitted"] and g_code == exp["code"]:
                stats["code_agree"] += 1
            else:
                agree = False
                if len(mismatches) < 50:
                    mismatches.append({"trace": [x["action"] for x in tr], "at": t["action"],
                                       "model": exp, "gateway": {"admitted": g_adm, "code": g_code}})
        stats["traces_agree"] += agree
    n = stats["traces"] or 1
    return {"template": template, **stats, "trace_agreement": round(stats["traces_agree"] / n, 4),
            "step_admit_agreement": round(stats["admit_agree"] / (stats["steps"] or 1), 4),
            "step_code_agreement": round(stats["code_agree"] / (stats["steps"] or 1), 4),
            "mismatch_examples": mismatches}


def run(n_traces: int = 2000, world: World | None = None) -> dict:
    t0 = time.monotonic()
    world = world or World()
    out = {}
    for name, wname, tmpl in (("pay", "record", "pay"), ("pay_ablation", "record", "pay_ablation"),
                              ("pay_dup", "dup", "pay")):
        mc = check(RULES["v3H"], wname, tmpl, "careless", 3, export_traces=n_traces)
        out[name] = replay(world, tmpl, mc["traces"])
    return {"schema": "airlock/refine@1", "impl": os.environ.get("AIRLOCK_IMPL", "real"), "rules": "v3H",
            "results": out, "runtime_s": round(time.monotonic() - t0, 3)}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", type=int, default=2000)
    ap.add_argument("--out", default="eval/results/refine.json")
    a = ap.parse_args(argv)
    res = run(a.traces)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False, sort_keys=True)
    for t, r in res["results"].items():
        print(f"{t:14s} traces={r.get('traces', 0)} skipped_tlit={r.get('skipped_tlit', 0)} "
              f"trace_agree={r['trace_agreement']} step_admit={r['step_admit_agreement']} step_code={r['step_code_agreement']}")


if __name__ == "__main__":
    main()
