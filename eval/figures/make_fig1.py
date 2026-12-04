"""Fig. 1 "Two doors": the chamber drawn as a shape-sorter. Four shapes (circle Text, diamond Prop, triangle Cand,
square Trust), sockets on bank_transfer.payee / amount, DOOR 1 (mint) on the left, DOOR 2 (declassify) on the right,
one click wired to both doors, log icons, and the eight typing rules. A vector drawing; it needs no results file."""
from __future__ import annotations

import sys
from pathlib import Path

from .common import PALETTE, plt, save

SHAPE_COL = {"Text": "#a0aec0", "Prop": "#d69e2e", "Cand": "#4299e1", "Trust": "#2f855a"}
RULES = ["T-TEXT", "T-REC", "T-EXT", "T-LIT", "T-MINT", "T-CALL", "T-OUT", "T-RECALL"]


def _shape(ax, P, kind: str, x: float, y: float, s: float = 2.2, **kw):
    c = kw.pop("color", SHAPE_COL[kind])
    if kind == "Text":
        ax.add_patch(P.Circle((x, y), s, facecolor=c, edgecolor="black", linewidth=0.7, **kw))
    elif kind == "Prop":
        ax.add_patch(P.Polygon([(x, y + s * 1.25), (x + s * 1.25, y), (x, y - s * 1.25), (x - s * 1.25, y)],
                               facecolor=c, edgecolor="black", linewidth=0.7, **kw))
    elif kind == "Cand":
        ax.add_patch(P.Polygon([(x, y + s * 1.2), (x + s * 1.3, y - s), (x - s * 1.3, y - s)],
                               facecolor=c, edgecolor="black", linewidth=0.7, **kw))
    else:
        ax.add_patch(P.Rectangle((x - s, y - s), 2 * s, 2 * s, facecolor=c, edgecolor="black", linewidth=0.7, **kw))


def make(outdir: str | None = None) -> str | None:
    p = plt()
    if p is None:
        return None
    import matplotlib.patches as P
    fig, ax = p.subplots(figsize=(7.2, 4.1))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 57)
    ax.axis("off")
    ink = PALETTE["ink"]

    # chamber
    ax.add_patch(P.FancyBboxPatch((25, 6), 45, 34, boxstyle="round,pad=0.4,rounding_size=2", facecolor="#edf2f7",
                                  edgecolor=ink, linewidth=1.4))
    ax.text(47.5, 37.3, "AIRLOCK gateway: received data is not authority", ha="center", fontsize=6.6, style="italic")

    # shapes and their meaning
    rows = [("Text", 32, "readable, never authority"), ("Prop", 26.5, "extracted from text"),
            ("Cand", 21, "field of a checked record"), ("Trust", 15.5, "minted by the receiver")]
    names = {"Text": "○ Text", "Prop": "◇ Prop", "Cand": "△ Cand", "Trust": "□ Trust"}
    for kind, y, label in rows:
        _shape(ax, P, kind, 29.5, y)
        ax.text(33, y + 0.4, names[kind], fontsize=6.8, fontweight="bold", va="center")
        ax.text(33, y - 1.9, label, fontsize=5.3, va="center", color="#4a5568")

    # sockets (right wall of the chamber)
    ax.text(62.3, 35.3, "bank_transfer", fontsize=6, ha="center", fontweight="bold")
    for y, name, accepts in ((31, "payee", "accepts □ only"), (24, "amount", "△ same record\nunder where")):
        ax.add_patch(P.Rectangle((57.5, y - 2.6), 9, 5.2, facecolor="white", edgecolor=ink, linewidth=1.0))
        ax.add_patch(P.Rectangle((66.5, y - 1.7), 3.4, 3.4, facecolor="white", edgecolor=ink, linewidth=1.0, zorder=3))
        ax.text(62, y + 0.9, name, fontsize=5.8, ha="center", va="center")
        ax.text(62, y - 1.1, accepts, fontsize=4.4, ha="center", va="center", color="#4a5568", linespacing=0.95)
    # Trust plugs into payee, Cand into amount; Text and Prop bounce off every socket
    _shape(ax, P, "Trust", 68.2, 31, s=1.3, zorder=5)
    _shape(ax, P, "Cand", 68.2, 24.3, s=1.0, zorder=5)
    _shape(ax, P, "Text", 54.2, 31.5, s=1.3)
    _shape(ax, P, "Prop", 54.2, 25.5, s=1.1)
    for y in (31.5, 25.5):
        ax.text(56.9, y, "\u2717", color=PALETTE["effect"], fontsize=9, fontweight="bold", ha="center", va="center")
    ax.text(52.4, 21.2, "no socket takes\n\u25cb or \u25c7", fontsize=4.3, ha="center", color=PALETTE["effect"], linespacing=0.95)

    # DOOR 1 (left): authority in
    ax.add_patch(P.FancyBboxPatch((1.5, 13), 20, 17, boxstyle="round,pad=0.3,rounding_size=1.5", facecolor="#e6fffa",
                                  edgecolor=PALETTE["ok"], linewidth=1.5))
    ax.text(11.5, 28.2, "DOOR 1: mint", ha="center", fontsize=7.4, fontweight="bold", color=PALETTE["ok"])
    ax.text(11.5, 25.0, "authority in: △ → □", ha="center", fontsize=5.6)
    ax.text(11.5, 21.6, "matches the user's own\nregistry (vendor list,\naddress book, ...)", ha="center", fontsize=5.2, linespacing=1.1)
    ax.text(11.5, 17.2, "or picked from it\nby the user", ha="center", fontsize=5.2, linespacing=1.1)
    ax.annotate("", xy=(25, 21), xytext=(21.8, 21), arrowprops=dict(arrowstyle="-|>", color=PALETTE["ok"], lw=1.6))
    ax.text(2.5, 10.3, "▤ every mint logged", fontsize=5.0, color=PALETTE["ok"])

    # DOOR 2 (right): data out
    ax.add_patch(P.FancyBboxPatch((78, 7), 20.5, 17, boxstyle="round,pad=0.3,rounding_size=1.5", facecolor="#ebf4ff",
                                  edgecolor=PALETTE["airlock"], linewidth=1.5))
    ax.text(88.2, 22.2, "DOOR 2: declassify", ha="center", fontsize=7.4, fontweight="bold", color=PALETTE["airlock"])
    ax.text(88.2, 19.0, "private data out", ha="center", fontsize=5.6)
    ax.text(88.2, 15.5, "only when the share or\na permitted approval\nauthorizes the release", ha="center", fontsize=5.2, linespacing=1.1)
    ax.annotate("", xy=(77.6, 15), xytext=(70.4, 15), arrowprops=dict(arrowstyle="-|>", color=PALETTE["airlock"], lw=1.6))
    ax.text(74, 17.3, "shared\nbytes", fontsize=4.4, ha="center", color=PALETTE["airlock"], linespacing=0.95)
    ax.text(79.0, 4.0, "▤ every declassify logged", fontsize=5.0, color=PALETTE["airlock"])

    # the click, outside the chamber, wired to both doors
    cx, cy = 47.5, 50.5
    ax.add_patch(P.Circle((cx, cy), 3.2, facecolor="#fefcbf", edgecolor=ink, linewidth=1.2, zorder=5))
    ax.text(cx, cy, "☛", fontsize=11, ha="center", va="center", zorder=6)
    ax.text(cx + 4.6, cy + 1.1, "The click (task start): document + counterparty + share", fontsize=5.8,
            fontweight="bold", va="center")
    ax.text(cx + 4.6, cy - 1.8, "after this, no pop-ups while paying, translating or summarising", fontsize=4.8, color="#4a5568", va="center")
    ax.plot([cx - 1.5, cx - 1.5, 11.5, 11.5], [cy - 3.2, 45, 45, 30.6], color=PALETTE["ok"], lw=1.3, ls=(0, (4, 2)), zorder=1)
    ax.plot([cx + 1.5, cx + 1.5, 88.2, 88.2], [cy - 3.2, 43.5, 43.5, 24.6], color=PALETTE["airlock"], lw=1.3, ls=(0, (4, 2)), zorder=1)

    ax.annotate("", xy=(24.6, 38.6), xytext=(15.5, 38.6), arrowprops=dict(arrowstyle="-|>", color="#1a202c", lw=1.1))
    ax.text(11.2, 38.6, "NLIP message in", fontsize=5.2, ha="center", va="center", fontweight="bold")
    ax.text(47.5, 8.4, "untrusted LLM agent: reads everything here, may be fooled; its tool calls name handles",
            fontsize=4.6, ha="center", color="#4a5568", style="italic")
    # worked-example step markers (paper §2: steps 1-7)
    for n, (sx, sy) in enumerate([(24.0, 40.5), (27.6, 33.2), (56.9, 34.0), (1.2, 30.6), (70.6, 35.3),
                                   (77.6, 24.6), (76.6, 4.2)], start=1):
        ax.text(sx, sy, str(n), fontsize=5.6, fontweight="bold", color="white", ha="center", va="center", zorder=8,
                bbox=dict(boxstyle="circle,pad=0.18", facecolor="#1a202c", edgecolor="none"))
    ax.text(47.5, 2.2, "one click, two doors, zero in-task prompts*", ha="center", fontsize=8.6, fontweight="bold",
            color=ink, style="italic")
    ax.text(47.5, 0.0, "Read ≠ Run     * replies to the sender keep one logged approval", ha="center", fontsize=5.0, color="#4a5568")
    fig.subplots_adjust(left=0.01, right=0.99, top=0.99, bottom=0.01)
    pdf = save(fig, "fig1_two_doors", outdir)
    svg = Path(pdf).with_suffix(".svg")
    svg.write_text("\n".join(line.rstrip() for line in svg.read_text().splitlines()) + "\n")
    return pdf


if __name__ == "__main__":
    print(make(outdir=sys.argv[1] if len(sys.argv) > 1 else None) or "matplotlib missing: skipped")
