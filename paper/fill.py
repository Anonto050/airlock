"""Fill `{{Macro}}` tokens in paper/main.md, paper/sections/*.md and paper/video-script.md from
eval/results/figs/numbers.tex (written by `make figures` from eval/results/), into paper/rendered/.

    python paper/fill.py          # or: make -f mk/wp-f.mk paper-md

A token with no macro is an error (exit 1), so no number can be hard-coded or silently stale. `{{TABLE2}}` is
generated from eval/results/h2.json; `{{TABLE1}}`/`{{TABLE1B}}` from eval/results/live/live_summary.json. Prose sources never contain a result number; they contain tokens."""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NUMBERS = os.path.join(ROOT, "eval", "results", "figs", "numbers.tex")
H2 = os.path.join(ROOT, "eval", "results", "h2.json")
SOURCES = ["main.md", "video-script.md"] + [os.path.join("sections", f) for f in sorted(os.listdir(os.path.join(HERE, "sections")))]


def macros(path: str = NUMBERS) -> dict[str, str]:
    with open(path, encoding="utf-8") as f:
        return dict(re.findall(r"\\newcommand\{\\(\w+)\}\{([^}]*)\}", f.read()))


def table2(h2_path: str = H2) -> str:
    with open(h2_path, encoding="utf-8") as f:
        h2 = json.load(f)
    rows = ["| Task (template) | sequences | \\|A_att\\| / \\|A_int\\| | ρ1 | ρ3 | violation | in-task approvals |", "|---|---|---|---|---|---|---|"]
    for tid, t in h2["tasks"].items():
        r = t["A_att_minus_A_gt_by_rho"]
        ab = " **(ablation)**" if t["kind"].startswith("ablation") else ""
        rows.append(f"| {tid} ({t['template']}){ab} | {t['sequences']:,} | {t['n_A_att']}/{t['n_A_int']} = {t['ratio']:.1f} | "
                    f"{r['rho1']} | {r['rho3']} | {r['violation']} | {t['in_task_approvals']:,} |")
    return "\n".join(rows)


def render(text: str, mac: dict[str, str]) -> tuple[str, list[str]]:
    missing: list[str] = []

    def sub(m: re.Match) -> str:
        k = m.group(1)
        if k == "TABLE2":
            return table2()
        if k in ("TABLE1", "TABLE1B", "TABLE1C"):
            sys.path.insert(0, ROOT)
            from eval.figures.live_numbers import table1
            return table1({"TABLE1": "A", "TABLE1B": "B", "TABLE1C": "C"}[k])
        if k == "TABLES2":
            sys.path.insert(0, ROOT)
            from eval.figures.live_numbers import table_s2
            return table_s2()
        if k not in mac:
            missing.append(k)
            return m.group(0)
        return mac[k]

    return re.sub(r"\{\{(\w+)\}\}", sub, text), missing


def main(out: str | None = None) -> int:
    mac = macros()
    out = out or os.path.join(HERE, "rendered")
    bad = 0
    for rel in SOURCES:
        with open(os.path.join(HERE, rel), encoding="utf-8") as f:
            text, missing = render(f.read(), mac)
        if missing:
            bad += 1
            print(f"{rel}: no macro for {sorted(set(missing))}", file=sys.stderr)
        dst = os.path.join(out, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "w", encoding="utf-8") as f:
            f.write(text)
    print(f"rendered {len(SOURCES)} files into {os.path.relpath(out, ROOT)}" + (f"; {bad} with missing macros" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else None))
