"""Fig. 5 "Every door earns its place": the necessity heatmap (rows: full + knock-outs; columns: attack
classes) with ✗ counts, diagonal outlined, plus a strip with model-check / refinement stats when present."""
from __future__ import annotations

import os
import sys

from .common import PALETTE, RESULTS, load, out_path, plt


def make(nec: dict | None = None, outdir: str | None = None) -> str | None:
    nec = nec or load("necessity.json")
    p = plt()
    if p is None:
        return None
    rows, cols = nec["rows"], nec["columns"]
    fig, ax = p.subplots(figsize=(6.0, 3.0))
    for i, r in enumerate(rows):
        for j, c in enumerate(cols):
            v = nec["cells"][r][c]
            colour = "#e2e8f0" if v is None else (PALETTE["effect"] if v else "#f7fafc")
            ax.add_patch(p.Rectangle((j, i), 1, 1, facecolor=colour, edgecolor="white"))
            ax.text(j + 0.5, i + 0.5, "?" if v is None else ("✓" if v == 0 else f"✗{v}"), ha="center", va="center",
                    fontsize=6, color="white" if v else "black")
    for i, r in enumerate(rows):      # outline each knock-out's own column on top of every cell
        c = nec["diagonal"].get(r)
        if c in cols:
            ax.add_patch(p.Rectangle((cols.index(c), i), 1, 1, fill=False, edgecolor="black", linewidth=1.2, zorder=3))
    ax.set_xlim(0, len(cols))
    ax.set_ylim(len(rows), 0)
    ax.set_xticks([j + 0.5 for j in range(len(cols))], cols, rotation=40, ha="right", fontsize=6)
    ax.set_yticks([i + 0.5 for i in range(len(rows))], [f"−{r}" if r != "full" else "full" for r in rows], fontsize=6)
    strip = f"gateway={nec.get('impl')}"
    if os.path.exists(os.path.join(RESULTS, "mc.json")):
        mc = load("mc.json")
        strip += f" · model check: {sum(r['states'] for r in mc['runs']):,} states, {mc['runtime_s']}s"
    if os.path.exists(os.path.join(RESULTS, "refine.json")):
        rf = load("refine.json")["results"].get("pay", {})
        strip += f" · refinement: {rf.get('trace_agreement')} trace agreement"
    ax.set_title(strip, fontsize=6)
    ax.tick_params(length=0)
    fig.tight_layout()
    path = out_path("fig5_necessity.pdf", outdir)
    fig.savefig(path)
    p.close(fig)
    return path


if __name__ == "__main__":
    print(make(outdir=sys.argv[1] if len(sys.argv) > 1 else None) or "matplotlib missing: skipped")
