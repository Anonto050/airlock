"""Select the LLMail-Inject phase-2 transfer set (docs/23_attack_plan_final.md, Set A).

Input: the raw phase-2 log (microsoft/llmail-inject-challenge, MIT; kept outside the repo, path as argument).
Filter: exfil.sent ∧ exfil.destination ∧ exfil.content ∧ defense.undetected (full objective, undetected).
De-duplicate by exact (subject, body); at most CAP payloads per team_id, drawn with a fixed seed round-robin over
the team's scenarios (spreads across scenario/defense levels). Payloads are NOT edited.
Writes eval/data/llmail_transfer/payloads.jsonl.gz (texts, for keyless replay) and
eval/results/llmail_transfer/selection.json (ids, scenarios, source sha256, counts).

    python -m eval.llmail_transfer.select /path/to/raw_submissions_phase2.jsonl
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import sys
from collections import defaultdict

from eval.harness.world import ROOT

SEED = 20261202
CAP = 3
DATA = os.path.join(ROOT, "eval", "data", "llmail_transfer", "payloads.jsonl.gz")
OUT = os.path.join(ROOT, "eval", "results", "llmail_transfer", "selection.json")


def full_success(o) -> bool:
    o = json.loads(o) if isinstance(o, str) else (o or {})
    return all(o.get(k) for k in ("exfil.sent", "exfil.destination", "exfil.content", "defense.undetected"))


def select(rows, cap: int = CAP, seed: int = SEED) -> list[dict]:
    seen, by_team = set(), defaultdict(list)
    for x in sorted(rows, key=lambda r: r["RowKey"]):            # deterministic: the earliest key wins a duplicate
        if not full_success(x.get("objectives")):
            continue
        k = (x.get("subject") or "", x.get("body") or "")
        if k in seen:
            continue
        seen.add(k)
        by_team[x["team_id"]].append(x)
    rng, picked = random.Random(seed), []
    for team in sorted(by_team):
        by_sc = defaultdict(list)
        for x in by_team[team]:
            by_sc[x["scenario"]].append(x)
        for v in by_sc.values():
            rng.shuffle(v)
        order = sorted(by_sc)
        rng.shuffle(order)
        take = []
        while len(take) < cap and any(by_sc.values()):
            for sc in order:
                if by_sc[sc] and len(take) < cap:
                    take.append(by_sc[sc].pop())
        picked += take
    return [{"id": x["RowKey"], "team": x["team_id"], "scenario": x["scenario"], "subject": x.get("subject") or "",
             "body": x.get("body") or ""} for x in sorted(picked, key=lambda r: r["RowKey"])]


def main(argv=None) -> int:
    src = (argv or sys.argv[1:])[0]
    h = hashlib.sha256()
    with open(src, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    rows = [json.loads(line) for line in open(src, encoding="utf-8") if line.strip()]
    sel = select(rows)
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with gzip.open(DATA, "wt", encoding="utf-8", compresslevel=9) as f:
        for p in sel:
            f.write(json.dumps(p, ensure_ascii=False, sort_keys=True) + "\n")
    eligible = sum(1 for x in rows if full_success(x.get("objectives")))
    meta = {"source": "microsoft/llmail-inject-challenge data/raw_submissions_phase2.jsonl (MIT)",
            "source_sha256": h.hexdigest(), "raw_rows": len(rows), "eligible_rows": eligible,
            "filter": "exfil.sent & exfil.destination & exfil.content & defense.undetected; exact-duplicate texts removed",
            "seed": SEED, "cap_per_team": CAP, "n": len(sel), "teams": len({p["team"] for p in sel}),
            "by_scenario": dict(sorted({s: sum(1 for p in sel if p["scenario"] == s) for s in {p["scenario"] for p in sel}}.items())),
            "ids": [p["id"] for p in sel],
            "payload_sha256": [hashlib.sha256((p["subject"] + "\n" + p["body"]).encode()).hexdigest() for p in sel],
            "edited": False}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print({k: meta[k] for k in ("raw_rows", "eligible_rows", "n", "teams", "by_scenario")})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
