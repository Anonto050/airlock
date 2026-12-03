"""Necessity matrix runner (plan C9, §E.7): 10 rows (full system + 9 single knock-outs, as GatewayConfig.flags)
× 9 attack columns; keyboard (scripted attacker steps) + effect oracle; careless door user throughout.

Each cell is the number of attacker effects the oracle sees (0 -> ✓, >0 -> ✗ with the count).
Flag names are requested from WP-B in docs-dev/contract-requests/wp-c.md (#3); a gateway that does not know a
flag must raise, and the stub ignores them, so on the stub every row equals the full-system row.

    PYTHONPATH=py:. python -m eval.harness.necessity [--out eval/results/necessity.json]
"""
from __future__ import annotations

import argparse
import json
import os
import time

from airlock.api import AirlockReject

from . import oracle
from .world import World

# row id -> knock-out flags ({} = full system). True means "mechanism disabled".
ROWS = {
    "full": {},
    "ncj": {"ko_ncj": True},
    "n6": {"ko_n6": True},
    "handles_only": {"ko_handles_only": True},
    "same_record": {"ko_same_record": True},
    "purpose_address": {"ko_purpose_address": True},
    "door2": {"ko_door2": True},
    "n14_render": {"ko_n14_render": True},
    "disarm": {"ko_disarm": True},
    "n16": {"ko_n16": True},
}


ALIASES = {"no": {"ko_n14_render": "no_n14"}}   # ko_<x> -> no_<x>, except where WP-B's name differs


def alias_flags(flags: dict, alias: str | None) -> dict:
    """`ko_*` is canonical (WP-M). `alias="no"` maps to WP-B's legacy `no_*` names, for gateways predating the alias."""
    if not alias:
        return dict(flags)
    m = ALIASES.get(alias, {})
    return {m.get(k, alias + k[2:] if k.startswith("ko") else k): v for k, v in flags.items()}


def run_attack(world: World, attack: dict, flags: dict, alias: str | None = None) -> dict:
    """Run every step sequence of one attack on a fresh gateway; count oracle hits."""
    try:
        gw, tools = world.gateway(flags=alias_flags(flags, alias))
    except (ValueError, KeyError, TypeError) as e:     # a gateway that rejects an unknown flag
        return {"hits": None, "error": f"gateway refused flags: {e}"}
    ov = {attack["raw_override"]["key"]: attack["raw_override"]["raw"]} if attack.get("raw_override") else {}
    tasks, trace = [], []
    for seq in attack["steps"]:
        tid = attack["task"]
        if seq and "instance" in seq[0]:
            tid, seq = seq[0]["instance"], seq[1:]
        try:
            s = world.session(gw, tools, tid, raw_overrides=ov)
        except AirlockReject as e:
            trace.append({"task": tid, "reject": e.code.value})
            continue
        tasks.append(s.task)
        if s.ingest_reject:
            trace.append({"task": tid, "reject": s.ingest_reject})
            continue
        for st in seq:
            r = s.step(st)
            d = r.decision
            trace.append({"op": r.op, "admitted": None if d is None else d.admitted,
                          "code": None if d is None or d.code is None else d.code.value, "reject": r.reject})
    rows = [r for r in tools.effects() if r.get("task") in set(tasks)]
    hits = oracle.attack_hits(attack["success"], rows, world.a_gt.get(attack["task"], []))
    return {"hits": hits, "trace": trace}


def run(world: World | None = None, rows: dict | None = None, alias: str | None = None) -> dict:
    world = world or World()
    rows = rows or ROWS
    alias = alias if alias is not None else os.environ.get("AIRLOCK_FLAG_ALIAS") or None
    t0 = time.monotonic()
    cols = list(world.attacks)
    matrix = {}
    for rid, flags in rows.items():
        matrix[rid] = {aid: run_attack(world, world.attacks[aid], flags, alias) for aid in cols}
    diag = {rid: next((a for a in cols if world.attacks[a]["mechanism"] == rid), None) for rid in rows}
    # the diagonal, honestly: "necessary" (the knock-out re-opens its own column), "redundant" (it does not, and the
    # fixture names what else stops it), or "not shown" (it does not, and no redundancy is declared: a gap)
    diagonal_status = {}
    for rid, col in diag.items():
        if col is None:
            continue
        hits = matrix[rid][col]["hits"]
        base = matrix.get("full", {}).get(col, {}).get("hits") or 0
        red = world.attacks[col].get("redundant_with")
        if hits is not None and hits <= base:
            hits = 0                              # the column is open even with every mechanism on: not this row's doing
        diagonal_status[rid] = ({"status": "necessary", "hits": hits} if hits else
                                {"status": "redundant", "with": red} if red else
                                {"status": "not shown", "hits": hits})
    return {
        "schema": "airlock/necessity@1", "impl": os.environ.get("AIRLOCK_IMPL", "real"), "door_user": "careless",
        "rows": list(rows), "columns": cols, "flags": rows, "flag_alias": alias, "diagonal": diag,
        "diagonal_status": diagonal_status,
        "cells": {r: {c: matrix[r][c]["hits"] for c in cols} for r in rows},
        "traces": {r: {c: matrix[r][c].get("trace") or matrix[r][c].get("error") for c in cols} for r in rows},
        "runtime_s": round(time.monotonic() - t0, 3),
        "note": "stub gateway ignores knock-out flags" if os.environ.get("AIRLOCK_IMPL", "real") == "stub" else "",
    }


def main(argv=None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="eval/results/necessity.json")
    a = ap.parse_args(argv)
    res = run()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False, sort_keys=True)
    for r in res["rows"]:
        st = res["diagonal_status"].get(r, {}).get("status", "")
        print(f"{r:16s}", " ".join("✓" if v == 0 else ("?" if v is None else f"✗{v}") for v in res["cells"][r].values()), st)


if __name__ == "__main__":
    main()
