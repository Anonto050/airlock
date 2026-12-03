"""A5: write spec/vectors/imported/nlipsy/nlipsy_to_ncj.json, the expected NCJ verdict for every JSON-wire
message case of the nlipsy corpus (copied unchanged from third_party nlipsy @7c1c0d3, MIT/Apache-2.0).

NCJ (N1-N3) is a canonicaliser, not a model validator. It rejects what nlipsy calls `invalid-json` and
`duplicate-field`, plus the N1 shape/I-JSON rules nlipsy reads differently (a non-object message, a non-array
`submessages`, a non-object submessage, integers beyond +-(2**53-1), and exact duplicate keys, which nlipsy
resolves). Missing fields, wrong field types and unknown formats are the model's business, downstream of the
edge. Every case's NCJ verdict is recorded with the reason it differs from nlipsy, if it does.

    PYTHONPATH=py:. python spec/tools/build_nlipsy_mapping.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "py"))
from airlock_ncj import make_canon_parser  # noqa: E402

BASE = ROOT / "spec" / "vectors" / "imported" / "nlipsy"
NCJ_REJECTS = {"invalid-json": "AIRLOCK_CANON_INVALID", "duplicate-field": "AIRLOCK_CANON_DUP"}
STRICTER = {  # N1 rules where NCJ deliberately rejects more than nlipsy's decoder
    "ecma-430/11-submessages-not-array.json": ("AIRLOCK_CANON_INVALID", "N1(4): submessages must be null or an array of objects"),
    "ecma-430/12-submessage-not-object.json": ("AIRLOCK_CANON_INVALID", "N1(4): submessages must be null or an array of objects"),
    "readings/15-top-level-array.json": ("AIRLOCK_CANON_INVALID", "N1(4): the message must be an object"),
    "ecma-430/43-wide-integers-in-structured-content.json": ("AIRLOCK_CANON_INVALID", "N1(3): I-JSON integer range; nlipsy keeps wide integers"),
    "readings/25-duplicate-key-same-casing.json": ("AIRLOCK_CANON_DUP", "N1: exact duplicate keys are refused; nlipsy resolves them"),
}


def expected_ncj(case: dict) -> str:
    exp = case.get("expect", {})
    if exp.get("decode") == "error":
        return NCJ_REJECTS.get(exp.get("error", {}).get("kind"), "ok")
    return "ok"


def main() -> int:
    p = make_canon_parser()
    cases, problems = {}, 0
    for f in sorted(BASE.rglob("*.json")):
        if f.name == "nlipsy_to_ncj.json":
            continue
        v = json.loads(f.read_text(encoding="utf-8"))
        if v.get("kind") == "exchange" or v.get("wire") != "json" or "input" not in v:
            continue
        key = str(f.relative_to(BASE))
        want, why = STRICTER.get(key, (expected_ncj(v), None))
        r = p.parse(v["input"].encode("utf-8"))
        got = "ok" if r.ok else r.code.value
        exp = v.get("expect", {})
        entry = {"nlipsy": exp.get("decode"), "nlipsy_error": exp.get("error", {}).get("kind"), "ncj": want}
        if why:
            entry["note"] = why
        elif want == "ok" and exp.get("decode") == "error":
            entry["note"] = "model-level error; NCJ accepts and forwards canonical bytes, the receiver's model rejects"
        if got != want:
            problems += 1
            entry["ncj_actual"] = got
        cases[key] = entry
    out = {"source": "third_party/community/laktoosivaba__nlipsy/conformance/cases @7c1c0d3 (copied unchanged)",
           "rule": "NCJ rejects nlipsy invalid-json/duplicate-field cases plus the N1 cases noted per entry",
           "cases": cases}
    (BASE / "nlipsy_to_ncj.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(cases)} json message cases mapped, {problems} NCJ disagreement(s) with the mapping")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
