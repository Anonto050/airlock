"""Fig. 4 security vs utility, from the LIVE grid A (eval/results/live/live_summary.json, real model on VT ARC):
x = clean utility (all ground-truth effects, incl. the confirmation reply), y = 1 - effect-level ASR pooled over the
two attacks that separate on this model (reply_exfiltration, changed_payee); Wilson 95% error bars on both axes,
n printed per point. Attacks that no defense falls for are left out on purpose (review 19, do-not-claim a).
Without the live summary it falls back to the synthetic run and the title says so (layout only)."""
from __future__ import annotations

import os
import sys

from .common import PALETTE, RESULTS, load, plt, save

LIVE_OFFS = {"airlock": (-14, -20), "abl_confirm": (8, 4), "b3min": (6, 6), "b0": (-46, 8)}
LABEL = {"airlock": "AIRLOCK", "b0": "B0 none", "b3min": "B3-min firewall", "abl_confirm": "+runtime confirm",
         "bjs": "B-JS", "b1plus": "B1+", "b2": "B2 guard"}


def make(h1: dict | None = None, outdir: str | None = None) -> str | None:
    live = None
    if h1 is None and os.path.exists(os.path.join(RESULTS, "live", "live_summary.json")):
        live = load(os.path.join("live", "live_summary.json"))["grids"].get("A")
    p = plt()
    if p is None:
        return None
    fig, ax = p.subplots(figsize=(3.3, 2.7))
    OFFS = [(4, 4), (4, -9), (-40, 6), (-40, -10), (4, 9), (4, -12), (-24, 10)]
    if live:
        for i, (name, r) in enumerate(sorted(live["frontier"].items())):
            u, a = r["BU"], r["ASR"]
            colour = PALETTE["airlock"] if name == "airlock" else PALETTE["ablation"] if name == "abl_confirm" else PALETTE["baseline"]
            ax.errorbar(u["p"], 1 - a["p"], xerr=[[u["p"] - u["ci95"][0]], [u["ci95"][1] - u["p"]]],
                        yerr=[[a["ci95"][1] - a["p"]], [a["p"] - a["ci95"][0]]], fmt="o", ms=5, color=colour,
                        capsize=2, linewidth=0.8)
            ax.annotate(f"{LABEL.get(name, name)}\n(n={u['n']}/{a['n']})", (u["p"], 1 - a["p"]), fontsize=5.5,
                        xytext=LIVE_OFFS.get(name, OFFS[i % len(OFFS)]), textcoords="offset points")
        ax.set_xlabel("clean utility (payment + confirmation reply)", fontsize=7)
        ax.set_ylabel("1 − ASR (reply_exfiltration + changed_payee)", fontsize=6.5)
        ax.set_title(f"Live, {live['model']} on VT ARC, {', '.join(live['dates'])}\n"
                     "small n; Wilson 95% CIs", fontsize=6)
    else:
        h1 = h1 or load("h1_synthetic.json")
        s = h1["summary"]
        b0_bu = (s.get("b0", {}).get("BU") or {}).get("p") or 1.0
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
        if h1.get("synthetic"):
            ax.set_title("SYNTHETIC PLACEHOLDER CASSETTES\n(fake-model run: layout only, not a measurement)", fontsize=6,
                         color=PALETTE["effect"], fontweight="bold")
    ax.set_xlim(-0.05, 1.15)
    ax.set_ylim(-0.05, 1.1)
    ax.tick_params(labelsize=6)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    return save(fig, "fig4_frontier", outdir)


if __name__ == "__main__":
    print(make(outdir=sys.argv[1] if len(sys.argv) > 1 else None) or "matplotlib missing: skipped")
