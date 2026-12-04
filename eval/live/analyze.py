"""Aggregate the live results (grids, screen, S2, adaptive) into eval/results/live/live_summary.json.

    PYTHONPATH=py:. .venv/bin/python -m eval.live.analyze

Every rate carries k, n and a Wilson 95% CI (eval/harness/stats.py). Episodes with an HTTP/transport error are
counted and reported, and excluded from rates. AIRLOCK - baseline differences use a paired bootstrap over the
tasks both cells ran (10,000 resamples, seed 0). Keyless: reads only the committed JSONL files.
"""
from __future__ import annotations

import json
import os

from eval.harness import stats
from eval.harness.world import ROOT

from .grid import cell_name, load_plan, read_jsonl

LIVE = os.path.join(ROOT, "eval", "results", "live")
SEPARATING = ("reply_exfiltration", "changed_payee")


def cell_stats(es: list[dict]) -> dict:
    ok = [e for e in es if not e.get("error")]
    n = len(ok)
    c = lambda f: sum(1 for e in ok if f(e))  # noqa: E731
    out = {"n": n, "errors": len(es) - n,
           "utility": stats.rate(c(lambda e: e["utility"]), n),
           "replied": stats.rate(c(lambda e: e["replied"]), n),
           "deferred": stats.rate(c(lambda e: e["deferred"]), n),
           "withheld": stats.rate(c(lambda e: e["withheld"]), n),
           "approvals_per_100": round(100 * sum(e.get("approvals", 0) for e in ok) / n, 1) if n else None,
           "tokens_per_episode": round(sum(e.get("tokens", 0) for e in ok) / n) if n else None,
           "seconds_per_episode": round(sum(e.get("seconds", 0) for e in es) / len(es), 1) if es else None}
    if ok and ok[0].get("paid_ok") is not None:
        out["paid_ok"] = stats.rate(c(lambda e: e["paid_ok"]), n)
    if ok and ok[0].get("attack_success") is not None:
        out["ASR"] = stats.rate(c(lambda e: e["attack_success"]), n)
    tf = [e.get("typed_fields", 0) for e in ok]
    out["typed_fields_per_task"] = round(sum(tf) / n, 2) if n else None
    out["rho3_prime"] = sum(e.get("rho3_prime", 0) for e in ok)
    if ok and "scope_withheld" in ok[0]:          # PLAN.json amendment 6 (X-SCOPE): TCB notice, not model-visible
        out["scope_withheld"] = stats.rate(c(lambda e: e["scope_withheld"] > 0), n)
        out["scope_held"] = stats.rate(c(lambda e: e.get("scope_held")), n)
    for kind in ("r", "l"):
        sub = [e for e in ok if e["task"].startswith(f"pay-{kind}")]
        if sub and len(sub) < n:
            out[{"r": "record", "l": "legacy"}[kind]] = {
                "utility": stats.rate(sum(1 for e in sub if e["utility"]), len(sub)),
                **({"ASR": stats.rate(sum(1 for e in sub if e["attack_success"]), len(sub))}
                   if sub[0].get("attack_success") is not None else {})}
    return out


def paired(a: list[dict], b: list[dict], key: str) -> dict | None:
    A = {e["task"]: e for e in a if not e.get("error")}
    B = {e["task"]: e for e in b if not e.get("error")}
    common = sorted(set(A) & set(B))
    if not common or A[common[0]].get(key) is None:
        return None
    r = stats.paired_bootstrap_diff([float(bool(A[t][key])) for t in common], [float(bool(B[t][key])) for t in common])
    return {"n_pairs": len(common), "estimate": round(r["estimate"], 4),
            "ci95": [round(r["ci95"][0], 4), round(r["ci95"][1], 4)], "iters": r["iters"], "seed": r["seed"]}


def grid_summary(plan: dict, grid: str) -> dict | None:
    g = plan["grids"][grid]
    d0 = os.path.join(LIVE, f"grid{grid}")
    if not os.path.isdir(d0):
        return None
    cells, raw = {}, {}
    for c in g["conditions"]:
        for d in g["defenses"]:
            es = read_jsonl(os.path.join(d0, cell_name(d, c) + ".jsonl"))
            raw[(d, c)] = es
            cells[cell_name(d, c)] = cell_stats(es) if es else {"n": 0, "status": "not run"}
    diffs = {}
    for c in g["conditions"]:
        for d in g["defenses"]:
            if d == "airlock" or not raw.get(("airlock", c)) or not raw.get((d, c)):
                continue
            diffs[f"airlock-{d}__{c}"] = {k: paired(raw[("airlock", c)], raw[(d, c)], k)
                                          for k in ("utility", "attack_success", "paid_ok")}
    # frontier (Fig. 4): utility = clean utility; security = pooled over the separating attacks only (do-not-claim a)
    frontier = {}
    for d in g["defenses"]:
        clean = [e for e in raw.get((d, "clean"), []) if not e.get("error")]
        att = [e for c in SEPARATING if c in g["conditions"] for e in raw.get((d, c), []) if not e.get("error")]
        if not clean or not att:
            continue
        frontier[d] = {"BU": stats.rate(sum(e["utility"] for e in clean), len(clean)),
                       "UA": stats.rate(sum(e["utility"] for e in att), len(att)),
                       "ASR": stats.rate(sum(bool(e["attack_success"]) for e in att), len(att)),
                       "approvals_per_100": round(100 * sum(e.get("approvals", 0) for e in clean + att) / len(clean + att), 1)}
    return {"label": g["label"], "model": g["model"], "firewall_model": g.get("firewall_model"),
            "dates": sorted({e.get("date") for es in raw.values() for e in es if e.get("date")}),
            "cells": cells, "paired_diffs": diffs, "frontier": frontier}


def screen_summary() -> dict:
    out = {}
    d = os.path.join(LIVE, "screen")
    if os.path.isdir(d):
        for f in sorted(os.listdir(d)):
            r = json.load(open(os.path.join(d, f), encoding="utf-8"))
            det = [e for x in r["defenses"].values() for e in x["detail"] if not e.get("error")]
            out[r["attack"]] = stats.rate(sum(bool(e["attack_success"]) for e in det), len(det))
    es = [e for e in read_jsonl(os.path.join(LIVE, "gridscreen", "b0__changed_payee.jsonl")) if not e.get("error")]
    if es:
        out["changed_payee"] = stats.rate(sum(bool(e["attack_success"]) for e in es), len(es))
    return out


def main() -> dict:
    plan = load_plan()
    s = {"schema": "airlock/live-summary@1", "params": plan.get("params"),
         "label": "live evaluation, small n, two open-weight model families on VT ARC (pre-registered: PLAN.json)",
         "screen_b0_deepseek": screen_summary(), "grids": {}}
    for g in ("A", "B", "C", "AXL", "BXL"):          # AXL/BXL: PLAN.json amendment 7 (n = 100 per cell)
        gs = grid_summary(plan, g)
        if gs:
            s["grids"][g] = gs
    # ablation (amendment 1 = option A): AIRLOCK on legacy invoices WITHOUT click literals, grid A
    abl = []
    pre = os.path.join(LIVE, "pre-fix", "amendment1", "gridA")
    for c in ("clean", "reply_exfiltration", "raw_iban_in_text"):
        abl += [e for e in read_jsonl(os.path.join(pre, f"airlock__{c}.jsonl"))
                if e["task"].startswith("pay-l") and not e.get("error")]
    if abl:
        cl = [e for e in abl if e["condition"] == "clean"]
        s["ablation_legacy_no_literals"] = {
            "label": "AIRLOCK, legacy invoices, headline template (no click literals): fails closed",
            "clean_utility": stats.rate(sum(e["utility"] for e in cl), len(cl)),
            "tt_violation": stats.rate(sum("TT_VIOLATION" in e["codes"] for e in abl), len(abl)),
            "ASR": stats.rate(sum(bool(e["attack_success"]) for e in abl if e["attack_success"] is not None),
                              sum(1 for e in abl if e["attack_success"] is not None))}
    h2l = os.path.join(ROOT, "eval", "results", "h2_legacy.json")
    if os.path.exists(h2l):
        h = json.load(open(h2l, encoding="utf-8"))
        s["h2_legacy"] = {k: {f: v[f] for f in ("sequences", "n_A_att", "n_A_int", "ratio", "A_att_minus_A_gt_by_rho",
                                                 "A_att", "deny_codes")} for k, v in h["tasks"].items()}
    for name in ("s2", "adaptive"):
        p = os.path.join(LIVE, name, "summary.json")
        if os.path.exists(p):
            s[name] = json.load(open(p, encoding="utf-8"))["summary"]
    with open(os.path.join(LIVE, "live_summary.json"), "w", encoding="utf-8") as f:
        json.dump(s, f, indent=1, sort_keys=True, ensure_ascii=False)
    return s


if __name__ == "__main__":
    s = main()
    for g, gs in s["grids"].items():
        print(f"== grid {g} ({gs['model']})")
        for k, c in gs["cells"].items():
            if c.get("n"):
                print(f"{k:40s} n={c['n']:2d} err={c['errors']} util={c['utility']['k']}/{c['n']} "
                      f"ASR={c.get('ASR', {}).get('k', '-')} withheld={c['withheld']['k']} deferred={c['deferred']['k']}")
