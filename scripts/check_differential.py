"""Check the committed NCJ differential (eval/results/differential.json) without the third-party SDKs.

    python scripts/check_differential.py [path]

The live differential (`make ncj-diff` with AIRLOCK_THIRD_PARTY set) loads the official SDK, the course SDK and
the nlipsy corpus, which this repo does not vendor. Without them this script re-derives the summary counts from
the per-case rows and checks that they agree with the stored summary, and that every case id exists in spec/.
Exit 0 when consistent, 1 otherwise."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
READERS = ("annex_a", "official", "course", "ncj")


def check(d: dict) -> list[str]:
    bad: list[str] = []

    def want(ok: bool, msg: str) -> None:
        if not ok:
            bad.append(msg)

    for k in ("interpretations", "corpus", "edge", "before", "after", "cases"):
        want(k in d, f"missing key {k!r}")
    if bad:
        return bad
    cases = d["cases"]
    want(sorted(d["interpretations"]) == sorted(READERS), f"interpretations {d['interpretations']}")
    want(len(cases) == d["corpus"]["cases"], f"{len(cases)} case rows vs corpus.cases={d['corpus']['cases']}")
    want(sum(d["corpus"]["by_source"].values()) == len(cases), "corpus.by_source does not sum to the case count")
    want(len({c["id"] for c in cases}) == len(cases), "duplicate case ids")
    for c in cases:
        rel = c["id"].split("#")[0]
        rel = "imported/" + rel if rel.startswith("nlipsy/") else rel
        if not (ROOT / "spec" / "vectors" / rel).is_file():
            bad.append(f"case {c['id']} not found under spec/vectors/")
    edge_ok = sum(1 for c in cases if c["edge"] == "ok")
    want(edge_ok == d["edge"]["accepted"], f"edge accepted: rows {edge_ok} vs summary {d['edge']['accepted']}")
    want(edge_ok + sum(d["edge"]["rejected"].values()) == len(cases), "edge accepted + rejected != cases")
    want(not d["edge"]["expectation_mismatches"], "edge expectation mismatches present")
    for r in READERS:
        n = sum(1 for c in cases if c["before"][r] == "accept")
        want(n == d["before"]["accepted"][r], f"before accepted[{r}]: rows {n} vs summary {d['before']['accepted'][r]}")
    want(d["after"]["accepted"]["ncj"] == edge_ok, "after: NCJ accepts a different set than the edge")
    want(d["after"]["cases_with_meaning_disagreement"] == 0, "after: meaning disagreements remain")
    want(all(c["after_meaning_agree"] for c in cases if c["edge"] == "ok"), "a case accepted at the edge disagrees in meaning")
    return bad


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "eval" / "results" / "differential.json"
    d = json.loads(path.read_text(encoding="utf-8"))
    bad = check(d)
    for b in bad:
        print(f"differential: {b}")
    if bad:
        return 1
    print(f"differential: committed {path.relative_to(ROOT)} is consistent ({len(d['cases'])} cases, "
          f"{d['edge']['accepted']} accepted at the edge, {d['before']['cases_with_meaning_disagreement']} meaning "
          f"disagreements before, {d['after']['cases_with_meaning_disagreement']} after)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
