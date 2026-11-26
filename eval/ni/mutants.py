"""Sensitivity of MA5: run every broken-gateway mutant over the default 5,000 pairs and record how soon and how often
it is caught (`first_mismatch_at`, `mismatching_pairs`). Output: eval/ni/results/mutants.json (make ni-mutants).

    python -m eval.ni.mutants [--pairs 5000] [--out eval/ni/results/mutants.json]
"""
from __future__ import annotations

import argparse
import json
import os

from eval.ni import broken, ni_diff


def run(pairs: int = 5000, seed: int = 1) -> dict:
    out = {}
    for name, wrap in sorted(broken.MUTANTS.items()):
        r = ni_diff.run(pairs, seed, wrap, minimise_first=1)
        out[name] = {"pairs": pairs, "caught": r["mismatching_pairs"] > 0, "mismatching_pairs": r["mismatching_pairs"],
                     "first_mismatch_at": r["first_mismatch_at"],
                     "fields": sorted({d["field"] for f in r["findings"] for d in f["diffs"]}),
                     "minimised_reproducer": r["findings"][0]["reproducer"] if r["findings"] else None}
    return {"harness": "eval.ni.mutants", "seed": seed, "mutants": out}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", type=int, default=5000)
    ap.add_argument("--out", default="eval/ni/results/mutants.json")
    a = ap.parse_args()
    res = run(a.pairs)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
        f.write("\n")
    for n, m in res["mutants"].items():
        print(f"{n:16s} caught={m['caught']} first_mismatch_at={m['first_mismatch_at']} mismatching={m['mismatching_pairs']}/{a.pairs} fields={m['fields']}")
    return 0 if all(m["caught"] for m in res["mutants"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
