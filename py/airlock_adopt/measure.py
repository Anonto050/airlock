"""Linter recall and precision on eval/data/lint40 (tool level: a tool is flagged iff `lint` returns a finding).

    PYTHONPATH=py:. python -m airlock_adopt.measure [--out eval/results/lint40.json]

Ground truth is `labels.json` (agent-drafted, WP-E). Reported for the first (baseline) vocabulary and the current one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

from . import lint

DATA = Path(__file__).resolve().parents[2] / "eval" / "data" / "lint40"
CAVEAT = ("lint40 is agent-drafted by the agent that wrote the linter. The vocabulary was first extended on all 20 seeded "
          "cases (recall 1.0, tuned on its own set); it was then reset to what the TUNING half alone justifies and the "
          "HELD-OUT half is reported separately. The held-out half was seen by the author, so even that number is "
          "optimistic. Quote the baseline (untuned) figure or the held-out figure, never the tuned-on-all 1.0.")


def split(labels: list) -> dict:
    """Deterministic 10/10 split of the seeded cases (and of the clean controls) by sha256('lint40-split:'+id)."""
    out = {}
    for seeded in (True, False):
        grp = sorted((x for x in labels if x["seeded"] == seeded),
                     key=lambda x: hashlib.sha256(("lint40-split:" + x["id"]).encode()).hexdigest())
        for i, x in enumerate(grp):
            out[x["id"]] = "tune" if i < len(grp) // 2 else "heldout"
    return out


def measure(tools: list, labels: list, baseline: bool, half: str | None = None) -> dict:
    sp = split(labels)
    if half:
        labels = [x for x in labels if sp[x["id"]] == half]
        tools = [t for t in tools if t["x-lint40-id"] in {x["id"] for x in labels}]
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
    return {"schema": "airlock/lint40@1", "provenance": "agent-drafted (WP-E)", "tuned_on_eval_set": True,
            "caveat": CAVEAT, "headline_recall": "baseline (untuned) vs held-out half: see baseline.recall and heldout.recall",
            "tools": len(tools), "seeded": sum(x["seeded"] for x in labels),
            "split": {"rule": "sha256('lint40-split:'+id) order within seeded and within clean, first half tunes",
                      **{h: [x["id"] for x in labels if split(labels)[x["id"]] == h] for h in ("tune", "heldout")}},
            "baseline": measure(tools, labels, True), "current": measure(tools, labels, False),
            "baseline_tune": measure(tools, labels, True, "tune"), "baseline_heldout": measure(tools, labels, True, "heldout"),
            "tune": measure(tools, labels, False, "tune"), "heldout": measure(tools, labels, False, "heldout")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="eval/results/lint40.json")
    a = ap.parse_args(argv)
    res = run()
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=1, sort_keys=True), encoding="utf-8")
    for k in ("baseline", "current", "tune", "baseline_heldout", "heldout"):
        r = res[k]
        print(f"{k:9s} recall={r['recall']} precision={r['precision']} tp={r['tp']} fp={r['fp']} fn={r['fn']} tn={r['tn']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
