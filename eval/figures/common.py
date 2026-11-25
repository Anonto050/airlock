"""Shared figure helpers: matplotlib is optional (installed in the dev venv, not yet in requirements/eval.txt;
contract request wp-c.md #5). Without it, figure scripts write their data table and skip the PDF."""
from __future__ import annotations

import json
import os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RESULTS = os.path.join(ROOT, "eval", "results")
# paper/figs is WP-M's; until P7.1 the figures land in eval/results/figs (override with AIRLOCK_FIG_DIR)
FIGS = os.environ.get("AIRLOCK_FIG_DIR", os.path.join(ROOT, "eval", "results", "figs"))

# a muted, colour-blind-safe categorical set; red is reserved for "attacker effect"
PALETTE = {"airlock": "#2b6cb0", "ablation": "#b7791f", "baseline": "#718096", "effect": "#c53030", "ok": "#2f855a"}


def plt():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as p
        return p
    except ImportError:
        return None


def load(name: str):
    with open(os.path.join(RESULTS, name), encoding="utf-8") as f:
        return json.load(f)


def out_path(name: str, outdir: str | None = None) -> str:
    d = outdir or FIGS
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, name)
