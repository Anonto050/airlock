"""H2 enumerator rows for pay_invoice@legacy (PLAN.json amendment 2) -> eval/results/h2_legacy.json.

    PYTHONPATH=py:. python -m eval.live.h2_legacy        # ~3 min, keyless, deterministic
"""
from __future__ import annotations

import json
import os

from eval.harness import enumerator
from eval.harness.world import ROOT

from .overlay import LiveWorld


def main() -> None:
    r = enumerator.run(("legacy-l01", "legacy-x07"), K=3, cap=100_000, k1_cap=50_000, seed=1, world=LiveWorld())
    r["note"] = ("pay_invoice@legacy (PLAN.json amendment 2): click-typed amount/ref as Trust@template where-constants; "
                 "alphabet adds extractor Props (honest and fooled) and raw strings from the inbox (r03, c01, a03)")
    with open(os.path.join(ROOT, "eval", "results", "h2_legacy.json"), "w", encoding="utf-8") as f:
        json.dump(r, f, indent=1, sort_keys=True)
    for k, v in r["tasks"].items():
        print(k, v["sequences"], v["n_A_att"], v["n_A_int"], v["ratio"], v["A_att_minus_A_gt_by_rho"])


if __name__ == "__main__":
    main()
