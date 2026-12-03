"""Regenerate the paper's macros from eval/results/ and compare them with the committed numbers.tex.

    python scripts/check_numbers.py [--committed eval/results/figs/numbers.tex]

The macros are rebuilt by eval.figures.make_all.macros into a temporary directory (the committed file is not
touched). Every \\newcommand value is split into numeric and text tokens: integers and text must match exactly,
decimals within a relative tolerance of 1e-6. Prints `numbers: N/N match` and exits 1 on any mismatch, a missing
macro or an extra macro."""
from __future__ import annotations

import argparse
import math
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT), str(ROOT / "py")):
    if p not in sys.path:
        sys.path.insert(0, p)

MACRO = re.compile(r"^\\newcommand\{\\([A-Za-z]+)\}\{(.*)\}\s*$")
TOKEN = re.compile(r"-?\d[\d,]*(?:\.\d+)?(?:[eE][-+]?\d+)?")
RTOL = 1e-6


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = MACRO.match(line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def tokens(v: str) -> list[str]:
    """Alternating text and number tokens, e.g. '[0.00, 0.16]' -> ['[', '0.00', ', ', '0.16', ']']."""
    out, i = [], 0
    for m in TOKEN.finditer(v):
        out += [v[i:m.start()], m.group()]
        i = m.end()
    return out + [v[i:]]


def same(a: str, b: str) -> bool:
    if a == b:
        return True
    ta, tb = tokens(a), tokens(b)
    if len(ta) != len(tb):
        return False
    for k, (x, y) in enumerate(zip(ta, tb)):
        if k % 2 == 0 or ("." not in x and "e" not in x.lower()) or ("." not in y and "e" not in y.lower()):
            if x != y:                      # text, or an integer: exact
                return False
            continue
        fx, fy = float(x.replace(",", "")), float(y.replace(",", ""))
        if not math.isclose(fx, fy, rel_tol=RTOL, abs_tol=0.0):
            return False
    return True


def regenerate() -> str:
    from eval.figures import make_all
    with tempfile.TemporaryDirectory() as d:
        path = make_all.macros(d)
        return Path(path).read_text(encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--committed", default=str(ROOT / "eval" / "results" / "figs" / "numbers.tex"))
    a = ap.parse_args()
    want = parse(Path(a.committed).read_text(encoding="utf-8"))
    got = parse(regenerate())
    bad = []
    for name, v in want.items():
        if name not in got:
            bad.append(f"  missing  \\{name}: committed {v!r}, not regenerated")
        elif not same(v, got[name]):
            bad.append(f"  differs  \\{name}: committed {v!r}, regenerated {got[name]!r}")
    for name in sorted(set(got) - set(want)):
        bad.append(f"  extra    \\{name}: regenerated {got[name]!r}, not in the committed file")
    ok = sum(1 for n, v in want.items() if n in got and same(v, got[n]))
    print(f"numbers: {ok}/{len(want)} match")
    for line in bad:
        print(line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
