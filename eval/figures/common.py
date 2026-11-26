"""Shared figure helpers. matplotlib is optional at import time (requirements/eval.txt pins it); without it the
figure scripts say so and skip. Every figure is written as PDF and SVG, deterministically (fixed metadata, fixed
SVG hash salt), so `make figures` twice gives byte-identical files."""
from __future__ import annotations

import json
import os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
RESULTS = os.path.join(ROOT, "eval", "results")
# the committed figures live in eval/results/figs (override with AIRLOCK_FIG_DIR); paper/main.tex reads them from there
FIGS = os.environ.get("AIRLOCK_FIG_DIR", os.path.join(ROOT, "eval", "results", "figs"))

# a muted, colour-blind-safe categorical set; red is reserved for "attacker effect"
PALETTE = {"airlock": "#2b6cb0", "ablation": "#b7791f", "baseline": "#718096", "effect": "#c53030", "ok": "#2f855a",
           "redundant": "#d6bcfa", "ink": "#1a202c", "paper": "#f7fafc", "grey": "#e2e8f0"}


class MissingInput(Exception):
    """A results file a figure needs is not there; the message says how to produce it."""


def plt():
    try:
        import matplotlib
        matplotlib.use("Agg")
        matplotlib.rcParams.update({"svg.hashsalt": "airlock", "svg.fonttype": "path", "pdf.fonttype": 42,
                                    "font.family": "DejaVu Sans", "axes.unicode_minus": False})
        import matplotlib.pyplot as p
        return p
    except ImportError:
        return None


def load(name: str):
    path = os.path.join(RESULTS, name)
    if not os.path.exists(path):
        raise MissingInput(f"{name} not found in eval/results/ (see ARTIFACT.md for the command that produces it)")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def out_path(name: str, outdir: str | None = None) -> str:
    d = outdir or FIGS
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, name)


def save(fig, stem: str, outdir: str | None = None) -> str:
    """Write <stem>.pdf and <stem>.svg; return the PDF path."""
    p = plt()
    pdf = out_path(stem + ".pdf", outdir)
    fig.savefig(pdf, bbox_inches="tight", pad_inches=0.04, metadata={"Creator": "airlock-figures", "Producer": "matplotlib", "CreationDate": None,
                               "ModDate": None, "Title": stem})
    fig.savefig(out_path(stem + ".svg", outdir), bbox_inches="tight", pad_inches=0.04, metadata={"Date": None, "Creator": "airlock-figures"})
    p.close(fig)
    return pdf
