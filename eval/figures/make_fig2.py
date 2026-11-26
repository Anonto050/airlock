"""Fig. 2 "One message, many meanings": the differential conformance matrix, before and after the canonical parse (NCJ).
Built from eval/results/differential.json (`make ncj-diff`, WP-A's airlock_conform). Rows are the four interpretations
of one byte string (Annex A schema, official SDK, course SDK, AIRLOCK NCJ); columns are vector groups taken from the
corpus ids. Left panel: share of the group each reader accepts when it reads the raw bytes. Right panel: after the
NCJ edge, the edge's acceptance and the share of accepted messages on which every reader means the same envelope.
The inset gives the pair counts."""
from __future__ import annotations

import sys

from .common import PALETTE, MissingInput, load, plt, save

NAMES = {"annex_a": "Annex A schema", "official": "official SDK", "course": "course SDK", "ncj": "AIRLOCK NCJ"}


def group(case_id: str) -> str:
    parts = case_id.split("/")
    if parts[0] == "nlipsy":
        return "nlipsy:" + parts[1]
    return {"ncj": "ncj"}.get(parts[1], parts[1]) if len(parts) > 2 else parts[1].split("#")[0]


def data(d: dict) -> dict:
    groups: dict[str, list[dict]] = {}
    for c in d["cases"]:
        groups.setdefault(group(c["id"]), []).append(c)
    cols = sorted(groups, key=lambda g: (-len(groups[g]), g))
    before = {n: [sum(1 for c in groups[g] if c["before"][n] == "accept") / len(groups[g]) for g in cols]
              for n in d["interpretations"]}
    edge_ok = [sum(1 for c in groups[g] if c["edge"] == "ok") / len(groups[g]) for g in cols]
    agree = []
    for g in cols:
        ok = [c for c in groups[g] if c["edge"] == "ok"]
        agree.append(None if not ok else sum(1 for c in ok if c["after_meaning_agree"]) / len(ok))
    return {"cols": cols, "n": [len(groups[g]) for g in cols], "before": before, "edge_ok": edge_ok, "agree": agree}


def make(d: dict | None = None, outdir: str | None = None) -> str | None:
    d = d or load("differential.json")
    missing = [n for n in NAMES if n not in d["interpretations"]]
    if missing:      # a reader whose checkout is absent would silently shrink the matrix: refuse instead
        raise MissingInput(f"differential.json lacks reader(s) {missing}; set AIRLOCK_THIRD_PARTY to the pinned "
                           f"third_party checkout and re-run `make -f mk/wp-f.mk ncj-diff`")
    p = plt()
    if p is None:
        return None
    import numpy as np
    import matplotlib.colors as mc
    r = data(d)
    cols, interp = r["cols"], d["interpretations"]
    fig, (a1, a2) = p.subplots(1, 2, figsize=(7.2, 2.7), gridspec_kw={"width_ratios": [len(interp), 3], "wspace": 0.06},
                               sharex=False)
    cm = mc.LinearSegmentedColormap.from_list("acc", ["#fed7d7", "#f7fafc", "#2b6cb0"])
    M = np.array([r["before"][n] for n in interp])
    a1.imshow(M, aspect="auto", cmap=cm, vmin=0, vmax=1)
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            a1.text(j, i, f"{M[i, j]*100:.0f}", ha="center", va="center", fontsize=4.8,
                    color="white" if M[i, j] > 0.7 else PALETTE["ink"])
    a1.set_yticks(range(len(interp)), [NAMES.get(n, n) for n in interp], fontsize=6.5)
    a1.set_xticks(range(len(cols)), [f"{c}\n(n={n})" for c, n in zip(cols, r["n"])], rotation=55, ha="right", fontsize=4.6)
    a1.set_title(f"before: each reader parses the raw bytes (% accepted)", fontsize=6.2)

    rows2 = np.array([r["edge_ok"], [np.nan if v is None else v for v in r["agree"]]], dtype=float)
    a2.imshow(np.ma.masked_invalid(rows2), aspect="auto", cmap=cm, vmin=0, vmax=1)
    for i in range(2):
        for j in range(len(cols)):
            v = rows2[i, j]
            a2.text(j, i, "–" if np.isnan(v) else f"{v*100:.0f}", ha="center", va="center", fontsize=4.8,
                    color="white" if (not np.isnan(v) and v > 0.7) else PALETTE["ink"])
    a2.set_yticks(range(2), ["NCJ edge\naccepts", "accepting readers\nmean the same"], fontsize=5.8)
    a2.yaxis.tick_right()
    a2.set_xticks(range(len(cols)), cols, rotation=55, ha="right", fontsize=4.6)
    a2.set_title("after: canonical bytes only (%)", fontsize=6.2)
    a2.set_xticks([])
    for ax in (a1, a2):
        ax.tick_params(length=0)
        for s in ax.spines.values():
            s.set_visible(False)
    b, a = d["before"], d["after"]
    inset = (f"{d['corpus']['cases']} cases, {len(interp)} readers, {b['pairs_total']} reader pairs.\n"
             f"Before: {b['pairs_disagreeing']}/{b['pairs_total']} pairs disagree; "
             f"{b['cases_with_meaning_disagreement']} cases read as different messages (security-relevant).\n"
             f"After NCJ: {a['cases_with_meaning_disagreement']} such cases (meaning compared among readers that accept; "
             f"Annex A accepts {a['accepted'].get('annex_a', 0)} canonical messages, so its cells are vacuous); "
             f"{d['edge']['accepted']} accepted, {sum(d['edge']['rejected'].values())} rejected at the edge.")
    fig.text(0.5, 0.005, inset, ha="center", va="bottom", fontsize=5.4, color=PALETTE["ink"], linespacing=1.25)
    fig.subplots_adjust(left=0.12, right=0.88, top=0.9, bottom=0.36)
    return save(fig, "fig2_conformance", outdir)


if __name__ == "__main__":
    print(make(outdir=sys.argv[1] if len(sys.argv) > 1 else None) or "matplotlib missing: skipped")
