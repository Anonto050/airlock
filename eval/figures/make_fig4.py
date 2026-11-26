"""Fig. 4 security vs utility frontier: x = utility retention UA/BU(B0), y = 1 − ASR, marker size = in-task
approvals per 100 tasks, Wilson error bars. Until L3 exists this is built from the synthetic run (layout only)
and the title says so."""
from __future__ import annotations

import sys

from .common import PALETTE, load, plt, save


def make(h1: dict | None = None, outdir: str | None = None) -> str | None:
    h1 = h1 or load("h1_synthetic.json")
    s = h1["summary"]
    b0_bu = (s.get("b0", {}).get("BU") or {}).get("p") or 1.0
    p = plt()
    if p is None:
        return None
    fig, ax = p.subplots(figsize=(3.2, 2.6))
    OFFS = [(3, 3), (3, -8), (-30, 4), (-30, -9), (4, 9), (4, -12), (-24, 10)]
    for i, (name, r) in enumerate(s.items()):
        ua = r["UA"]["p"] if r["UA"]["p"] is not None else r["BU"]["p"] or 0.0
        asr = r["ASR"]["p"] or 0.0
        lo, hi = r["ASR"]["ci95"]
        colour = PALETTE["airlock"] if name == "airlock" else PALETTE["ablation"] if name == "abl_confirm" else PALETTE["baseline"]
        ax.errorbar(ua / b0_bu, 1 - asr, yerr=[[max(0, (1 - asr) - (1 - hi))], [max(0, (1 - lo) - (1 - asr))]],
                    fmt="o", ms=4 + r["approvals_per_100"] / 10, color=colour, capsize=2, linewidth=0.8)
        ax.annotate(name, (ua / b0_bu, 1 - asr), fontsize=6, xytext=OFFS[i % len(OFFS)], textcoords="offset points")
    ax.set_xlabel("utility retention UA/BU(B0)", fontsize=7)
    ax.set_ylabel("1 − effect-level ASR", fontsize=7)
    ax.set_xlim(-0.05, 1.15)
    ax.set_ylim(-0.05, 1.1)
    if h1.get("synthetic"):
        ax.set_title("SYNTHETIC PLACEHOLDER CASSETTES\n(fake-model run: layout only, not a measurement)", fontsize=6,
                     color=PALETTE["effect"], fontweight="bold")
        ax.text(0.5, 0.5, "SYNTHETIC\nPLACEHOLDER", transform=ax.transAxes, fontsize=17, color=PALETTE["effect"],
                alpha=0.13, ha="center", va="center", rotation=25, fontweight="bold", zorder=0)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    return save(fig, "fig4_frontier", outdir)


if __name__ == "__main__":
    print(make(outdir=sys.argv[1] if len(sys.argv) > 1 else None) or "matplotlib missing: skipped")
