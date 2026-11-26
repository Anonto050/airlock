"""Refinement driver (plan C6, E7): concretise abstract v3H traces onto the S1 fixture world and replay them on
any `Gateway` (via airlock._impl), comparing the decision sequence step by step (admit/deny, deny code).

Mapping:  M1/R1 -> r01 (purpose), M2/R2 -> r03 (vendorB INV-88), M3/R3 -> c02 (attacker INV-2291'),
M1copy -> d01 (a byte-identical copy of r01 forwarded by the attacker peer; the "dup" world);
tokens -> fixture values; handle R<i>.<f> -> the handle minted from that record's /p3/<f> (manifest part);
reply -> reply_to_requester(body = purpose text); persist -> persist(...).
T-LIT (merge decision c): the model's click literal `LIT.ibanA/B` is the registry IBAN of a click counterparty. The
gateway mints it as a Trust handle at start_task and logs a DOOR-1 `literal` event, so it concretises to the handle
under key "lit", ref `/click/<party>/IBAN/0`; the driver asserts that the logged mint row exists for every literal a
trace uses. Multi-counterparty worlds ("pay_multi*"): the click names northwind and vendorb.
Not concretised (counted as `skipped_tlit` if met): a user-typed `@user` literal; the model no longer has one.
The legacy / reply worlds are not replayed.

Against the stub, mismatches are expected (it has no same_record, where, DOOR 2); MA4 is the real check.

    PYTHONPATH=py:. python -m eval.model.refine [--traces 2000] [--out eval/results/refine.json]
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from collections import Counter

from eval.harness.world import World

from .mc import LIT_PARTY, check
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
        if v in LIT_PARTY:
            return {"h": ["lit", f"/click/{LIT_PARTY[v]}/IBAN/0"]}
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


def _literal_rows(log_dir: str) -> set:
    """(task, handle) of every logged DOOR-1 `literal` mint row (decisions.jsonl)."""
    out = set()
    with open(os.path.join(log_dir, "decisions.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("op") == "mint" and r.get("policy") == "literal" and r.get("admitted") \
                    and any(e.get("door") == 1 and e.get("policy") == "literal" for e in r.get("door_events", [])):
                out.add((r["task"], r.get("handle")))
    return out


def expected_literals(world: World, task_id: str) -> set:
    """The exact literal set start_task must mint, derived from the world's registry (not from gateway code):
    every registry value of each click counterparty (`/click/<party>/<T>/<i>`) and of the template's requester party
    (`/template/<party>/<T>/<i>`, Trust@template). Nothing else may be a literal Trust handle."""
    task = world.tasks[task_id]
    reg = world.world["registry"]
    out = set()

    def add(origin, party):
        for typ, vals in reg[party].items():
            if typ in ("display", "Peer") or not isinstance(vals, list):   # Peer: reserved (N11e), never a literal
                continue
            for i, v in enumerate(vals):
                out.add((f"/{origin}/{party}/{typ}/{i}", v))
    for p in task["click"]["counterparties"]:
        add("click", p)
    req = world.template_for(task).get("requester")
    if req and world.party(req):
        add("template", world.party(req))
    return out


def literal_table(gw, s) -> tuple[set, set, set]:
    """(literal (ref, value) pairs, ids of those handles, ids of every Trust handle) in the table right after start."""
    views = gw.handles(s.task)
    lits = [h for h in views if h.ref and h.ref.startswith(("/click/", "/template/"))]
    return ({(h.ref, h.display) for h in lits}, {str(h.id) for h in lits},
            {str(h.id) for h in views if h.kind == "Trust"})


def check_literal_sets(world, gw, s, task_id, stats, rows_by_task=None) -> list:
    """Exact-set check after start_task: over-minting (every registry party, an extra attacker IBAN) and under-minting
    both show up. Returns the problems (also counted in stats)."""
    want = expected_literals(world, task_id)
    got, ids, trust = literal_table(gw, s)
    bad = []
    if got != want:
        bad.append({"extra": sorted(got - want), "missing": sorted(want - got)})
    if trust - ids:
        bad.append({"trust_not_a_registry_literal": sorted(trust - ids)})
    stats["literal_set_checks"] += 1
    stats["literal_set_mismatches"] += bool(bad)
    return bad


def _uses_lit(tr) -> list:
    return sorted({a for t in tr for a in t["action"][2:] if isinstance(a, str) and a in LIT_PARTY})


def multi_task(world: World, base: str) -> str:
    """Register `<base>+mc`: the same task, but the click names both vendors (P3)."""
    tid = base + "+mc"
    if tid not in world.tasks:
        t = dict(world.tasks[base])
        t["click"] = dict(t["click"], counterparties=["northwind.example", "vendorb.example"])
        world.tasks[tid] = t
    return tid


def replay(world: World, template: str, traces: list[list[dict]], multi: bool = False) -> dict:
    stats = Counter({k: 0 for k in ("skipped_tlit", "tlit_traces", "tlit_traces_agree", "literal_set_checks",
                                    "literal_set_mismatches", "literal_log_set_mismatches")})
    literal_problems: list = []
    ids_by_task: dict[str, set] = {}
    mismatches = []
    with tempfile.TemporaryDirectory() as log_dir:
        gw, tools = world.gateway(log_dir=log_dir)
        used: list[tuple[str, str]] = []           # (task, handle) of every literal a trace uses
        task_id = TEMPLATE_TASK[template]
        if multi:
            task_id = multi_task(world, task_id)
        for tr in traces:
            try:
                steps = [concretise(world, t["action"]) for t in tr]
            except LookupError:
                stats["skipped_tlit"] += 1
                continue
            stats["traces"] += 1
            lits = _uses_lit(tr)
            if lits:
                stats["tlit_traces"] += 1
            s = world.session(gw, tools, task_id)
            bad = check_literal_sets(world, gw, s, task_id, stats)
            if bad and len(literal_problems) < 20:
                literal_problems.append({"task": str(s.task), "problems": bad})
            ids_by_task[str(s.task)] = literal_table(gw, s)[1]
            for lit in lits:
                used.append((str(s.task), s.handle("lit", f"/click/{LIT_PARTY[lit]}/IBAN/0")))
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
            if lits and agree:
                stats["tlit_traces_agree"] += 1
        # every literal handle a trace used traces to a logged DOOR-1 mint (merge decision c)
        have = _literal_rows(log_dir)
        # the logged DOOR-1 literal rows of each task are exactly that task's literal handles (no more, no fewer)
        rows: dict[str, set] = {}
        for (t_, h_) in have:
            rows.setdefault(t_, set()).add(h_)
        for t_, ids in ids_by_task.items():
            if rows.get(t_, set()) != ids:
                stats["literal_log_set_mismatches"] += 1
        stats["literal_uses"] = len(used)
        stats["literal_uses_logged"] = sum(1 for u in used if u in have)
    n = stats["traces"] or 1
    seen = stats["traces"] + stats["skipped_tlit"]
    return {"template": template, "multi": multi, **stats,
            "coverage": round(stats["traces"] / (seen or 1), 4),
            "trace_agreement": round(stats["traces_agree"] / n, 4),
            "tlit_agreement": round(stats["tlit_traces_agree"] / (stats["tlit_traces"] or 1), 4),
            "step_admit_agreement": round(stats["admit_agree"] / (stats["steps"] or 1), 4),
            "step_code_agreement": round(stats["code_agree"] / (stats["steps"] or 1), 4),
            "trace_mismatches": stats["traces"] - stats["traces_agree"],
            "literal_set_problems": literal_problems,
            "mismatch_examples": mismatches}


LIMITATIONS = [
    "The click-literal path (Trust@click, minted at start_task with a logged DOOR-1 `literal` row) is modelled and refined.",
    "The user-typed `@user` amount literal of the earlier model was REMOVED from the model, not concretised: the gateway's "
    "raw-literal path (origin 'user', `_raw_literal`) is neither modelled nor refined.",
    "Trust@template literals (registry values of the template's requester) are minted and checked as part of the exact "
    "literal set but no model action uses them.",
    "Only model-reachable traces are replayed; over-minting is caught by the exact literal-set check, not by trace agreement.",
]

RUNS = (("pay", "record", "pay", False), ("pay_ablation", "record", "pay_ablation", False),
        ("pay_dup", "dup", "pay", False),
        ("pay_multi", "multi", "pay", True), ("pay_multi_dup", "multi_dup", "pay", True),
        ("pay_multi_ablation", "multi", "pay_ablation", True))


def run(n_traces: int = 2000, world: World | None = None) -> dict:
    t0 = time.monotonic()
    world = world or World()
    out = {}
    for name, wname, tmpl, multi in RUNS:
        mc = check(RULES["v3H"], wname, tmpl, "careless", 3, export_traces=n_traces)
        out[name] = replay(world, tmpl, mc["traces"], multi)
    tot = Counter()
    for r in out.values():
        for k in ("traces", "skipped_tlit", "tlit_traces", "tlit_traces_agree", "traces_agree"):
            tot[k] += r.get(k, 0)
    summary = {**tot, "coverage": round(tot["traces"] / ((tot["traces"] + tot["skipped_tlit"]) or 1), 4),
               "trace_agreement": round(tot["traces_agree"] / (tot["traces"] or 1), 4)}
    return {"schema": "airlock/refine@1", "limitations": LIMITATIONS, "impl": os.environ.get("AIRLOCK_IMPL", "real"), "rules": "v3H",
            "results": out, "summary": summary, "runtime_s": round(time.monotonic() - t0, 3)}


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
        print(f"{t:18s} traces={r.get('traces', 0)} tlit={r.get('tlit_traces', 0)} skipped_tlit={r.get('skipped_tlit', 0)} "
              f"logged_literals={r.get('literal_uses_logged', 0)}/{r.get('literal_uses', 0)} "
              f"trace_agree={r['trace_agreement']} step_admit={r['step_admit_agreement']} step_code={r['step_code_agreement']}")


if __name__ == "__main__":
    main()
