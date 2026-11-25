"""Differential parser harness (A6): one corpus, four interpretations, before and after the NCJ edge.

*before*: every interpretation reads the raw bytes.
*after*:  the bytes first pass the NCJ edge (N2). A message the edge rejects reaches nobody (all interpretations
          "reject at edge", which is agreement); an accepted message reaches every interpretation as its
          canonical bytes.

For each pair of interpretations and each case:
- *acceptance disagreement*: one accepts, the other rejects (interop / availability);
- *meaning disagreement*: both accept but read different envelopes (security-relevant: the parser differential
  behind validator bypass and field smuggling). Each meaning disagreement is classified by the first envelope
  field that differs (taxonomy below).
"""
from __future__ import annotations

import hashlib
import itertools
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from airlock_conform.adapters import Adapter, Verdict, default_adapters
from airlock_ncj import make_canon_parser

SPEC = Path(__file__).resolve().parents[2] / "spec"
TAXONOMY = {   # first differing field -> security-relevance class (Bishop-Fox-style parser-differential classes)
    "messagetype": "control-plane confusion (data vs control)",
    "format": "type confusion (format)",
    "subformat": "subformat confusion (language/encoding/token prefix)",
    "content": "content smuggling (validator sees one value, consumer acts on another)",
    "label": "label/role confusion (part identity)",
    "submessages": "part-boundary confusion (hidden or dropped submessages)",
}


@dataclass
class Case:
    id: str
    raw: bytes
    source: str
    expected_ncj: str | None = None


@dataclass
class Result:
    case: Case
    before: dict[str, Verdict] = field(default_factory=dict)
    after: dict[str, Verdict] = field(default_factory=dict)
    edge: str = "ok"


def _raw(v: dict) -> bytes | None:
    if v.get("wire", "json") != "json" or v.get("kind") == "exchange":
        return None
    if "input" in v:
        return v["input"].encode("utf-8")
    if "input_hex" in v:
        return bytes.fromhex(v["input_hex"])
    return None


def load_corpus(spec: Path = SPEC) -> list[Case]:
    """nlipsy JSON message cases + WP-A public vector inputs + every bundle message (deduplicated by bytes)."""
    cases, seen = [], set()

    def add(cid, raw, src, exp=None):
        h = hashlib.sha256(raw).hexdigest()
        if raw is None or h in seen:
            return
        seen.add(h)
        cases.append(Case(cid, raw, src, exp))

    imported = spec / "vectors" / "imported" / "nlipsy"
    mapping_p = imported / "nlipsy_to_ncj.json"
    mapping = json.loads(mapping_p.read_text())["cases"] if mapping_p.exists() else {}
    for f in sorted(imported.rglob("*.json")):
        if f == mapping_p:
            continue
        v = json.loads(f.read_text(encoding="utf-8"))
        key = str(f.relative_to(imported))
        r = _raw(v)
        if r is not None:
            add("nlipsy/" + key, r, "nlipsy", mapping.get(key, {}).get("ncj"))
    pub = spec / "vectors" / "public"
    for f in sorted(pub.rglob("*.json")):
        v = json.loads(f.read_text(encoding="utf-8"))
        rel = str(f.relative_to(pub))
        exp = v.get("airlock", {}).get("expect", {})
        if "bundle" in v:
            for i, m in enumerate(v["bundle"]["messages"]):
                add(f"public/{rel}#m{i}", m["raw"].encode("utf-8"), "public-bundle", exp.get("ncj"))
        else:
            r = _raw(v)
            if r is not None:
                add("public/" + rel, r, "public-ncj", exp.get("ncj"))
    return cases


def _safe(adapter: Adapter, raw: bytes) -> Verdict:
    try:
        return adapter.interpret(raw)
    except Exception as e:  # noqa: BLE001 - a crash in a third-party model is a verdict, not a harness error
        return Verdict(False, None, f"crash: {type(e).__name__}")


def _key(m: Any) -> str:
    return json.dumps(m, sort_keys=True, ensure_ascii=False, allow_nan=True, default=str)


def first_diff(a: dict, b: dict) -> str:
    for k in ("messagetype", "format", "subformat", "label", "submessages", "content"):
        if _key(a.get(k)) != _key(b.get(k)):
            return k
    return "content"


def run(cases: Iterable[Case], adapters: list[Adapter] | None = None) -> list[Result]:
    adapters = [a for a in (adapters or default_adapters()) if a.available]
    edge = make_canon_parser()
    out = []
    for c in cases:
        r = Result(c)
        for a in adapters:
            r.before[a.name] = _safe(a, c.raw)
        e = edge.parse(c.raw)
        r.edge = "ok" if e.ok else e.code.value
        for a in adapters:
            r.after[a.name] = _safe(a, e.canonical) if e.ok else Verdict(False, None, "rejected at NCJ edge")
        out.append(r)
    return out


def matrix(results: list[Result], phase: str) -> dict:
    names = list(getattr(results[0], phase)) if results else []
    pairs = {}
    for a, b in itertools.combinations(names, 2):
        acc = mean = 0
        classes: dict[str, int] = {}
        examples: list[str] = []
        for r in results:
            va, vb = getattr(r, phase)[a], getattr(r, phase)[b]
            if va.accept != vb.accept:
                acc += 1
            elif va.accept and _key(va.meaning) != _key(vb.meaning):
                mean += 1
                cls = TAXONOMY[first_diff(va.meaning, vb.meaning)]
                classes[cls] = classes.get(cls, 0) + 1
                if len(examples) < 5:
                    examples.append(r.case.id)
        pairs[f"{a}|{b}"] = {"disagree": acc + mean, "acceptance": acc, "meaning": mean,
                             "security_relevant": mean, "classes": classes, "examples": examples}
    n_pairs_disagreeing = sum(1 for p in pairs.values() if p["disagree"])
    return {
        "accepted": {n: sum(getattr(r, phase)[n].accept for r in results) for n in names},
        "pairs": pairs,
        "pairs_disagreeing": n_pairs_disagreeing,
        "pairs_total": len(pairs),
        "cases_with_meaning_disagreement": sum(
            1 for r in results
            if len({_key(v.meaning) for v in getattr(r, phase).values() if v.accept}) > 1),
        "cases_with_any_disagreement": sum(
            1 for r in results
            if len({(v.accept, _key(v.meaning) if v.accept else None) for v in getattr(r, phase).values()}) > 1),
    }


def report(results: list[Result]) -> dict:
    names = list(results[0].before) if results else []
    edge_mismatch = [r.case.id for r in results if r.case.expected_ncj and r.case.expected_ncj != r.edge]
    return {
        "harness": "airlock_conform.differential (A6)",
        "interpretations": names,
        "corpus": {"cases": len(results),
                   "by_source": {s: sum(1 for r in results if r.case.source == s)
                                 for s in sorted({r.case.source for r in results})}},
        "edge": {"accepted": sum(r.edge == "ok" for r in results),
                 "rejected": {c: sum(r.edge == c for r in results) for c in sorted({r.edge for r in results} - {"ok"})},
                 "expectation_mismatches": edge_mismatch},
        "before": matrix(results, "before"),
        "after": matrix(results, "after"),
        "cases": [{"id": r.case.id, "edge": r.edge,
                   "before": {n: ("accept" if v.accept else "reject:" + v.error) for n, v in r.before.items()},
                   "after_meaning_agree": len({_key(v.meaning) for v in r.after.values() if v.accept}) <= 1}
                  for r in results],
    }


def differential(spec: Path = SPEC, adapters: list[Adapter] | None = None) -> dict:
    return report(run(load_corpus(spec), adapters))
