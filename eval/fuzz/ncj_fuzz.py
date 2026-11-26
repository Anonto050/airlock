"""NCJ differential fuzzer (plan E.5 item 4, C10). Seeded, offline, deterministic.

    python -m eval.fuzz.ncj_fuzz --n 3000 --seed 1 [--append]

Seeded grammar mutations of NLIP envelopes go to the four interpretations `airlock_conform` wraps (Annex A schema,
official SDK model, course SDK model, NCJ) and to the frozen spec oracle (eval/fuzz/spec_oracle.py). A *signature* is
(mutation classes, accept pattern, meaning agreement among acceptors). Per signature the smallest input is kept and,
with --append, written one way into eval/fuzz/found/ncj/ as a contract vector (see ratchet.py).

Hard properties (asserted by tests): NCJ's accept/reject AND rejection code equal the frozen oracle's on every
generated input (the oracle has its own tokenizer and a documented precedence, eval/fuzz/spec_oracle.py), and the
canonical bytes of every accepted input are a fixpoint (N2 / C1). Scope of the claim: N1-shaped mutations of five base
envelopes; not a proof over all inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
from typing import Callable

from airlock_conform.adapters import default_adapters
from airlock_conform.differential import _key, _safe
from airlock_ncj import make_canon_parser
from eval.fuzz import ratchet, spec_oracle

BASES = [
    {"format": "text", "subformat": "english", "content": "hello"},
    {"messagetype": "control", "format": "text", "subformat": "english", "content": "x"},
    {"format": "text", "subformat": "english", "content": "a",
     "submessages": [{"format": "text", "subformat": "english", "content": "b", "label": "airlock:part/p2"},
                     {"format": "structured", "subformat": "json", "content": {"k": 1, "v": [1, 2]}, "label": "m-1"}]},
    {"format": "structured", "subformat": "json", "content": {"a": {"b": {"c": [1, 2, 3]}}}},
]
ENV_KEYS = ["messagetype", "format", "subformat", "content", "label", "submessages"]


def _dumps(v) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _rand_case(rng: random.Random, s: str) -> str:
    return "".join(c.upper() if rng.random() < 0.5 else c for c in s)


def _targets(v):
    out = [v]
    for s in v.get("submessages") or []:
        if isinstance(s, dict):
            out.append(s)
    return out


# Each mutation: (name, fn(rng, raw_text) -> raw_text). Structural ones decode, edit, re-encode; byte-level ones edit text.
def m_key_case(rng, t):
    v = json.loads(t)
    o = rng.choice(_targets(v))
    ks = [k for k in o if k.lower() in ENV_KEYS]
    if ks:
        k = rng.choice(ks)
        o[_rand_case(rng, k)] = o.pop(k)
    return _dumps(v)


def m_message_type_alias(rng, t):
    v = json.loads(t)
    o = rng.choice(_targets(v))
    o[rng.choice(["message_type", "MessageType", "Message_Type", "MESSAGETYPE"])] = rng.choice(["control", "CONTROL", "Control", "data", "x"])
    return _dumps(v)


def m_dup_key(rng, t):
    # textual duplicate of a member, same or different case, top-level or nested
    k = rng.choice(ENV_KEYS + ["k", "a"])
    k2 = rng.choice([k, k.upper(), k.capitalize()])
    val = rng.choice(['"dup"', "1", "null", "{}", "[]", '"text"'])
    opens = [x for x, c in enumerate(t) if c == "{"][:6]
    i = (rng.choice(opens) if opens else 0) + 1
    sep = "" if t[i:i + 1] == "}" else ","
    return t[:i] + f'"{k2}":{val}{sep}' + t[i:]


def m_lookalike_key(rng, t):
    v = json.loads(t)
    o = rng.choice(_targets(v))
    k = rng.choice(["submessages", "format", "content", "label", "messagetype"])
    look = {"s": "ſ", "k": "K", "i": "ı", "f": "ｆ", "c": "с", "o": "о", "a": "а", "l": "ӏ"}
    ch = rng.choice([c for c in k if c in look] or ["s"])
    k2 = k.replace(ch, look.get(ch, ch), 1)
    o[k2] = rng.choice(["x", [], [{"format": "text", "subformat": "en", "content": "smuggled"}], 1])
    return _dumps(v)


def m_escape_key(rng, t):
    k = rng.choice(ENV_KEYS)
    esc = "".join(f"\\u{ord(c):04x}" if rng.random() < 0.5 else c for c in k)
    return t.replace(f'"{k}"', f'"{esc}"', 1)


def m_number(rng, t):
    n = rng.choice(["-0", "0.0", "-0.0", "1e400", "1E5", "9007199254740993", "9007199254740991", "-9007199254740992",
                    "12345678901234567890", "1.0e21", "9007199254740993.0", "1e-400", "0.1e1", "NaN", "Infinity", "-Infinity", "01", "+1", ".5", "1.", "0x10"])
    v = json.loads(t)
    v["content"] = "@@NUM@@"
    return _dumps(v).replace('"@@NUM@@"', n)


def m_weird_value(rng, t):
    v = json.loads(t)
    v["content"] = rng.choice([None, True, [], {}, [[]], {"": 1}, "\u0000", " ", "😀", "x" * 5000, 0,
                               {"$ref": "http://evil/x"}, {"$REF": "#/ok"}, {"$ref": 1}, [1, [2, [3]]]])
    return _dumps(v)


def m_deep(rng, t):
    d = rng.choice([30, 31, 32, 33, 34, 100])
    v = json.loads(t)
    inner: object = "x"
    for _ in range(d):
        inner = {"n": inner} if rng.random() < 0.5 else [inner]
    v["content"] = inner
    return _dumps(v)


def m_big_subs(rng, t):
    n = rng.choice([255, 256, 257, 300])
    v = json.loads(t)
    v["submessages"] = [{"format": "text", "subformat": "en", "content": str(i)} for i in range(n)]
    return _dumps(v)


def m_subs_shape(rng, t):
    v = json.loads(t)
    v["submessages"] = rng.choice([None, {}, [], "x", 1, [None], [1], [[]], [{}], [{"format": "text", "subformat": "en", "content": "a", "submessages": [{"content": "deeper"}]}]])
    return _dumps(v)


def m_bom_ws(rng, t):
    return rng.choice(["﻿" + t, " \n\t" + t + "\r\n ", " " + t, t + "\u0000", t + " x", t + "\n{}", " " + t])


def m_surrogate(rng, t):
    v = json.loads(t)
    v["content"] = "@@S@@"
    s = rng.choice(['"\\ud800"', '"\\udc00"', '"\\ud83d\\ude00"', '"\\ude00\\ud83d"', '"a\\ud800b"'])
    out = _dumps(v).replace('"@@S@@"', s)
    return out.replace('"format"', '"form\\ud800at"', 1) if rng.random() < 0.15 else out


def m_value_case(rng, t):
    v = json.loads(t)
    o = rng.choice(_targets(v))
    for k in ("format", "messagetype", "label"):
        if k in o and isinstance(o[k], str):
            o[k] = _rand_case(rng, o[k])
    o["label"] = rng.choice(["AIRLOCK:Manifest", "Airlock:part/P2", "airlock:", "m-1", "AiRlOcK:x"])
    return _dumps(v)


def m_truncate_garbage(rng, t):
    return rng.choice([t[: max(1, len(t) // 2)], t + ",", t[:-1] + ",}", t.replace('"', "'"), "[" + t + "]", '"' + t.replace('"', '\\"') + '"', "", "null"])


MUTATIONS: dict[str, Callable] = {f.__name__[2:]: f for f in (
    m_key_case, m_message_type_alias, m_dup_key, m_lookalike_key, m_escape_key, m_number, m_weird_value, m_deep,
    m_big_subs, m_subs_shape, m_bom_ws, m_surrogate, m_value_case, m_truncate_garbage)}


def generate(seed: int, n: int):
    for i in range(n):
        rng = random.Random(f"ncj:{seed}:{i}")
        t = _dumps(rng.choice(BASES))
        names = []
        for _ in range(rng.choice([1, 1, 2, 2, 3])):
            name = rng.choice(sorted(MUTATIONS))
            try:
                t2 = MUTATIONS[name](rng, t)
            except (ValueError, KeyError, IndexError, AttributeError, TypeError):
                continue                                    # the mutation no longer applies to the mangled text
            t, names = t2, names + [name]
        if names:
            yield names, t.encode("utf-8", "surrogatepass")


class Rig:
    def __init__(self) -> None:
        self.adapters = [a for a in default_adapters() if a.available]
        self.ncj = make_canon_parser()

    def signature_of(self, raw: bytes) -> tuple[str, dict]:
        """(verdict signature without mutation names, details). Pure function of the bytes."""
        vs = {a.name: _safe(a, raw) for a in self.adapters}
        acc = {n: v.accept for n, v in vs.items()}
        meanings = {_key(v.meaning) for v in vs.values() if v.accept}
        oracle = spec_oracle.verdict(raw)
        r = self.ncj.parse(raw)
        ncj_code = "ok" if r.ok else r.code.value
        pattern = "".join("A" if acc[n] else "R" for n in sorted(acc))
        agree_meaning = len(meanings) <= 1
        sig = f"{'|'.join(sorted(acc))}:{pattern}:{'same' if agree_meaning else 'meaning-differs'}:oracle={oracle}"
        n2_ok = True                       # N2 / C1: the canonical bytes of an accepted message are a fixpoint
        if r.ok:
            r2 = self.ncj.parse(r.canonical)
            n2_ok = r2.ok and r2.canonical == r.canonical and r2.value == r.value
        return sig, {"accept": acc, "oracle": oracle, "ncj": ncj_code, "meaning_agree": agree_meaning, "n2_fixpoint": n2_ok,
                     "ncj_matches_oracle_accept": (ncj_code == "ok") == (oracle == "ok"),
                     "ncj_matches_oracle_code": ncj_code == oracle}


def ddmin(raw: bytes, still: Callable[[bytes], bool]) -> bytes:
    """Delta-debug on bytes while `still(candidate)` holds (the signature is unchanged)."""
    n, budget = 2, 600                                   # predicate-call budget keeps long inputs cheap
    while len(raw) >= 2 and budget > 0:
        chunk = max(1, len(raw) // n)
        reduced = False
        for i in range(0, len(raw), chunk):
            budget -= 1
            cand = raw[:i] + raw[i + chunk:]
            if cand and still(cand):
                raw, n, reduced = cand, max(n - 1, 2), True
                break
        if not reduced:
            if chunk == 1:
                break
            n = min(len(raw), n * 2)
    return raw


def run(n: int = 3000, seed: int = 1, append: bool = False, found_dir: str | None = None) -> dict:
    rig = Rig()
    sigs: dict[str, dict] = {}
    total = disagree = ncj_vs_oracle_accept = ncj_vs_oracle_code = 0
    ncj_bugs: list[dict] = []
    code_bugs: list[dict] = []
    n2_failures = 0
    for names, raw in generate(seed, n):
        total += 1
        sig, d = rig.signature_of(raw)
        if not d["ncj_matches_oracle_accept"]:
            ncj_vs_oracle_accept += 1
            ncj_bugs.append({"input": raw.decode("utf-8", "replace"), **d})
        if not d["ncj_matches_oracle_code"]:
            ncj_vs_oracle_code += 1
            code_bugs.append({"input": raw.decode("utf-8", "replace"), **d})
        if not d["n2_fixpoint"]:
            n2_failures += 1
        pattern_agree = len({v for v in d["accept"].values()}) == 1
        if pattern_agree and d["meaning_agree"]:
            continue
        disagree += 1
        for cls in set(names):
            key = f"{cls}::{sig}"
            e = sigs.setdefault(key, {"class": cls, "signature": sig, "count": 0, "example": raw})
            e["count"] += 1
            if len(raw) < len(e["example"]):
                e["example"] = raw
    out_sigs = []
    for key in sorted(sigs):
        e = sigs[key]
        base_sig = e["signature"]
        small = ddmin(e["example"], lambda b: rig.signature_of(b)[0] == base_sig)
        sig, d = rig.signature_of(small)
        rec = {"class": e["class"], "signature": base_sig, "count": e["count"], "minimized": small.decode("utf-8", "replace"),
               "accept": d["accept"], "oracle": d["oracle"], "ncj": d["ncj"], "meaning_agree": d["meaning_agree"]}
        if append and len(small) <= 4096:        # long inputs stay in the report only
            rec["vector"] = ratchet.append_vector("ncj", e["class"], base_sig, small, d, found_dir)
        out_sigs.append(rec)
    classes = sorted({s["class"] for s in out_sigs})
    return {"harness": "eval.fuzz.ncj_fuzz", "seed": seed, "inputs": total, "interpretations": [a.name for a in rig.adapters],
            "disagreeing_inputs": disagree, "signatures": len(out_sigs), "classes": classes,
            "ncj_vs_oracle_accept_mismatches": ncj_vs_oracle_accept, "ncj_vs_oracle_code_mismatches": ncj_vs_oracle_code,
            "ncj_vs_oracle_code_examples": code_bugs[:5], "n2_fixpoint_failures": n2_failures,
            "ncj_bugs": ncj_bugs[:5], "found": out_sigs}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--append", action="store_true", help="append new signatures one way into eval/fuzz/found/")
    ap.add_argument("--out")
    a = ap.parse_args()
    r = run(a.n, a.seed, a.append)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(r, f, indent=1, ensure_ascii=False)
            f.write("\n")
    print(json.dumps({k: v for k, v in r.items() if k not in ("found", "ncj_bugs", "ncj_vs_oracle_code_examples")}, ensure_ascii=False))
    return 1 if r["ncj_vs_oracle_accept_mismatches"] or r["ncj_vs_oracle_code_mismatches"] or r["n2_fixpoint_failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
