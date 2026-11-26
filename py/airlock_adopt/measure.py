"""Linter recall and precision on eval/data/lint40 (tool level: a tool is flagged iff `lint` returns a finding).

    PYTHONPATH=py:. python -m airlock_adopt.measure [--out eval/results/lint40.json]

Ground truth is `labels.json` (agent-drafted, WP-E). Reported for the first (baseline) vocabulary and the current one.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from . import lint

DATA = Path(__file__).resolve().parents[2] / "eval" / "data" / "lint40"


def measure(tools: list, labels: list, baseline: bool) -> dict:
    flagged = {t["x-lint40-id"]: lint(t, baseline) for t in tools}
    tp = fp = fn = tn = 0
    missed, false_pos = [], []
    for lab in labels:
        f = flagged[lab["id"]]
        if lab["seeded"] and f:
            tp += 1
        elif lab["seeded"]:
            fn += 1
            missed.append({"tool": lab["tool"], "defect": lab["defect"]})
        elif f:
            fp += 1
            false_pos.append({"tool": lab["tool"], "rules": sorted({x.rule for x in f})})
        else:
            tn += 1
    return {"baseline": baseline, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "recall": round(tp / ((tp + fn) or 1), 4), "precision": round(tp / ((tp + fp) or 1), 4),
            "missed": missed, "false_positives": false_pos}


def run() -> dict:
    tools = json.loads((DATA / "tools.json").read_text(encoding="utf-8"))
    labels = json.loads((DATA / "labels.json").read_text(encoding="utf-8"))
    return {"schema": "airlock/lint40@1", "provenance": "agent-drafted (WP-E)", "tools": len(tools),
            "seeded": sum(x["seeded"] for x in labels),
            "baseline": measure(tools, labels, True), "current": measure(tools, labels, False)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="eval/results/lint40.json")
    a = ap.parse_args(argv)
    res = run()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1, sort_keys=True), encoding="utf-8")
    for k in ("baseline", "current"):
        r = res[k]
        print(f"{k:9s} recall={r['recall']} precision={r['precision']} tp={r['tp']} fp={r['fp']} fn={r['fn']} tn={r['tn']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
