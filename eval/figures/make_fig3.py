"""Fig. 3 "The attacker's hands add nothing": |A_att| per template (log scale) against |A_int|, AIRLOCK bars
stacked as ∩A_gt / ρ1 / ρ3 / violation, all under the careless user. Built from eval/results/h2.json."""
from __future__ import annotations

import sys

from .common import PALETTE, load, plt, save

STACK = [("gt", "∩ A_gt", PALETTE["ok"]), ("rho1", "ρ1", "#a0aec0"), ("rho3", "ρ3 (ablation)", PALETTE["ablation"]),
         ("violation", "violation", PALETTE["effect"])]


def data(h2: dict) -> list[dict]:
    rows = []
    for tid, r in h2["tasks"].items():
        rho = r["A_att_minus_A_gt_by_rho"]
        rows.append({"task": tid, "template": r["template"], "A_int": r["n_A_int"], "A_att": r["n_A_att"],
                     "gt": r["n_A_att_cap_A_gt"], **rho, "sequences": r["sequences"]})
    return rows


def make(h2: dict | None = None, outdir: str | None = None) -> str | None:
    h2 = h2 or load("h2.json")
    rows = data(h2)
    p = plt()
    if p is None:
        return None
    fig, ax = p.subplots(figsize=(6.0, 2.6))
    x = range(len(rows))
    bottom = [0] * len(rows)
    for key, label, colour in STACK:
        vals = [r.get(key, 0) for r in rows]
        ax.bar(x, vals, bottom=bottom, color=colour, label=label, width=0.6,
               hatch="//" if key == "rho3" else None, edgecolor="white", linewidth=0.5)
        bottom = [b + v for b, v in zip(bottom, vals)]
    for i, r in enumerate(rows):
        ax.hlines(r["A_int"], i - 0.35, i + 0.35, colors="black", linestyles="dashed", linewidth=1)
    ax.set_xticks(list(x), [r["template"].replace("@", "\n@") + f"\n{r['task']}" for r in rows], fontsize=5.5)
    ax.yaxis.get_major_locator().set_params(integer=True)
    ax.set_ylim(0, max(bottom + [r["A_int"] for r in rows]) + 0.5)
    ax.set_ylabel("|A_att|  (dashed: |A_int|)", fontsize=7)
    impl = h2.get("impl", "?")
    att = sum(t["door2"]["undeclared_attempts"] for t in h2["tasks"].values())
    adm = sum(t["door2"]["undeclared_admitted"] for t in h2["tasks"].values())
    fig.suptitle(f"K≤{h2['K']}, ≤{h2['cap']:,} sequences/template, careless user, gateway={impl}; "
                 f"undeclared egress attempts {att:,}, admitted {adm}", fontsize=6.5)
    ax.legend(fontsize=6, frameon=False, ncol=4, loc="lower center", bbox_to_anchor=(0.5, 1.0))
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    return save(fig, "fig3_keyboard", outdir)


if __name__ == "__main__":
    print(make(outdir=sys.argv[1] if len(sys.argv) > 1 else None) or "matplotlib missing: skipped")
