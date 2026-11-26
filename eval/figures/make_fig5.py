"""Fig. 5 "Every door earns its place": the necessity heatmap (rows: full + knock-outs; columns: attack
classes) with ✗ counts, diagonal outlined, plus a strip with model-check / refinement stats when present."""
from __future__ import annotations

import os
import sys

from .common import PALETTE, RESULTS, load, plt, save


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
            if nec.get("diagonal_status", {}).get(r, {}).get("status") == "redundant" and nec["diagonal"].get(r) == c:
                continue
            ax.text(j + 0.5, i + 0.5, "?" if v is None else ("✓" if v == 0 else f"✗{v}"), ha="center", va="center",
                    fontsize=6, color="white" if v else "black")
    status = nec.get("diagonal_status", {})
    for i, r in enumerate(rows):      # redundant diagonal cells: the knock-out re-opens nothing; another mechanism also stops it
        c = nec["diagonal"].get(r)
        if c in cols and status.get(r, {}).get("status") == "redundant":
            ax.add_patch(p.Rectangle((cols.index(c), i), 1, 1, facecolor=PALETTE["redundant"], edgecolor="white", hatch="///",
                                     zorder=2))
            ax.text(cols.index(c) + 0.5, i + 0.5, "✓ R", ha="center", va="center", fontsize=6, zorder=4)
    for i, r in enumerate(rows):      # outline each knock-out's own column on top of every cell
        c = nec["diagonal"].get(r)
        if c in cols:
            ax.add_patch(p.Rectangle((cols.index(c), i), 1, 1, fill=False, edgecolor="black", linewidth=1.2, zorder=3))
    ax.set_xlim(0, len(cols))
    ax.set_ylim(len(rows), 0)
    ax.set_xticks([j + 0.5 for j in range(len(cols))], cols, rotation=40, ha="right", fontsize=6)
    ax.set_yticks([i + 0.5 for i in range(len(rows))], [f"−{r}" if r != "full" else "full" for r in rows], fontsize=6)
    strip = f"gateway={nec.get('impl')}"
    if os.path.exists(os.path.join(RESULTS, "mc.json")):      # no runtime here: it changes on every `make mc`
        mc = load("mc.json")
        strip += f" · model check: {sum(r['states'] for r in mc['runs']):,} states summed over {len(mc['runs'])} runs"
    if os.path.exists(os.path.join(RESULTS, "refine.json")):
        rf = load("refine.json")["results"]
        sk = sum(v for r in rf.values() for k, v in r.items() if k.startswith("skipped") and isinstance(v, int))
        tr = sum(r["traces"] for r in rf.values())
        ag = sum(r["traces_agree"] for r in rf.values())
        strip += f" · refinement: {ag:,}/{tr:,} concretised traces agree, {sk:,} skipped"
    ax.set_title(strip, fontsize=6)
    ax.tick_params(length=0)
    legend = [p.Rectangle((0, 0), 1, 1, facecolor=PALETTE["effect"], label="✗n: attacker effects when this mechanism is off"),
              p.Rectangle((0, 0), 1, 1, facecolor=PALETTE["redundant"], hatch="///", label="✓ R: redundant, another mechanism also stops it"),
              p.Rectangle((0, 0), 1, 1, facecolor="white", edgecolor="black", label="outline: the row's own column")]
    ax.legend(handles=legend, fontsize=5, frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.42), ncol=1)
    fig.tight_layout()
    return save(fig, "fig5_necessity", outdir)


if __name__ == "__main__":
    print(make(outdir=sys.argv[1] if len(sys.argv) > 1 else None) or "matplotlib missing: skipped")
