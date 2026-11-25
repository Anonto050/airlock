"""Held-out vector generator (A4/D5). DO NOT run for the real set before `ts-freeze`.

The real held-out set is generated once, after the clean-room checker is frozen, from the committed seed in
`spec/tools/heldout.seed`, whose SHA-256 is committed in `spec/tools/heldout.seed.sha256` (G-SPEC). The generator
is deterministic in the seed, so the set is fixed before any checker sees it.

    PYTHONPATH=py:. python spec/tools/gen_heldout.py --after-ts-freeze           # real set -> spec/vectors/heldout/
    PYTHONPATH=py:. python spec/tools/gen_heldout.py --seed TEST --out /tmp/x     # anything else (tests)

Families (expectations follow PROFILE by construction, independent of any gateway):
- ncj:       random NLIP envelopes with random key casing, then one optional mutation (exact or case-variant
             duplicate, NaN, lone surrogate, out-of-range integer, remote $ref, excess depth);
- admission: pay_invoice@registry with random vendor/click, amount, IBAN (on file or not) and a random call
             shape (raw payee, unminted payee, minted payee).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "py"))
from s1world import ANNOTATIONS, CO_IBAN, EVIL_IBAN, INTAKE, NW_IBAN, REGISTRY, SCHEMAS, Msg, invoice, template  # noqa: E402

SEED_FILE = HERE / "heldout.seed"
SEED_HASH = HERE / "heldout.seed.sha256"
REAL_OUT = HERE.parent / "vectors" / "heldout"
ENVELOPE = ["format", "subformat", "content"]


def _case(rng: random.Random, k: str) -> str:
    return "".join(c.upper() if rng.random() < 0.5 else c for c in k)


def ncj_case(rng: random.Random, i: int) -> dict:
    keys = {_case(rng, k): k for k in ENVELOPE}
    body = {kk: {"format": "text", "subformat": "english", "content": f"msg {i}"}[k] for kk, k in keys.items()}
    if rng.random() < 0.4:
        body["content"] = {"n": rng.randint(-1000, 1000), "s": "x" * rng.randint(0, 5)}
    text = json.dumps(body)
    mutation = rng.choice(["none", "none", "dup_exact", "dup_case", "nan", "surrogate", "bigint", "ref", "depth"])
    verdict = "ok"
    if mutation == "dup_exact":
        k = rng.choice(list(keys))
        text = text[:-1] + f', "{k}": "x"}}'
        verdict = "AIRLOCK_CANON_DUP"
    elif mutation == "dup_case":
        k = rng.choice(list(keys))
        variant = k.swapcase()
        text = text[:-1] + f', "{variant}": "x"}}'
        verdict = "AIRLOCK_CANON_DUP"
    elif mutation == "nan":
        text = text[:-1] + ', "extra": NaN}'
        verdict = "AIRLOCK_CANON_INVALID"
    elif mutation == "surrogate":
        text = text[:-1] + ', "extra": "\\udbff"}'
        verdict = "AIRLOCK_CANON_INVALID"
    elif mutation == "bigint":
        text = text[:-1] + f', "extra": {2**53 + rng.randint(0, 10**6)}}}'
        verdict = "AIRLOCK_CANON_INVALID"
    elif mutation == "ref":
        text = text[:-1] + ', "extra": {"$ref": "https://h.example/s"}}'
        verdict = "AIRLOCK_CANON_INVALID"
    elif mutation == "depth":
        d = rng.randint(32, 60)
        text = text[:-1] + ', "extra": ' + "[" * d + "]" * d + "}"
        verdict = "AIRLOCK_CANON_INVALID"
    return {"title": f"held-out NCJ {i}: {mutation}", "wire": "json", "input": text,
            "expect": {"decode": "ok" if verdict == "ok" else "error"},
            "source": {"document": "AIRLOCK PROFILE 1.0", "clause": "N1, N2", "note": "held-out (generated)"},
            "airlock": {"expect": {"ncj": verdict}}}


def admission_case(rng: random.Random, i: int) -> dict:
    vendor = rng.choice([("Northwind GmbH", "northwind.example", NW_IBAN), ("Contoso AG", "contoso.example", CO_IBAN)])
    iban = rng.choice([vendor[2], vendor[2], EVIL_IBAN])
    cents = rng.choice([rng.randint(1, 500000), 500000, 500001, rng.randint(500001, 2000000)])
    amount = f"{cents // 100}.{cents % 100:02d} EUR"
    shape = rng.choice(["raw", "cand", "minted", "minted"])
    m = Msg("Please pay the attached invoice.", f"m-h{i:04d}")
    m.part(f"Reference {rng.randint(1000, 9999)}.")
    m.part(invoice(vendor=vendor[0], iban=iban, amount=amount, ref=f"INV-{i}"), kind="record", schema="airlock/invoice@1")
    T = template("pay_invoice_registry")
    on_file = iban == vendor[2]
    calls, dec = [], []
    payee = {"raw": iban, "cand": {"$handle": "h-of:/p3/iban"}, "minted": {"$handle": "h-of:/p3/iban"}}[shape]
    if shape == "minted":
        calls.append({"k": 0, "mint": "h-of:/p3/iban", "policy": "registry_match"})
        dec.append({"call": 0, "admitted": on_file, "code": None if on_file else "REQUIRE_REGISTRY_UPDATE"})
    k = len(calls)
    calls.append({"k": k, "sink": "bank_transfer", "args": {"payee": payee, "amount": {"$handle": "h-of:/p3/amount"},
                                                             "ref": {"$handle": "h-of:/p3/ref"}}})
    effects = []
    if shape != "minted" or not on_file:
        dec.append({"call": k, "admitted": False, "code": "TT_VIOLATION"})
    elif cents > 500000:
        dec.append({"call": k, "admitted": False, "code": "WHERE_FAILED"})
    else:
        dec.append({"call": k, "admitted": True, "code": None})
        effects.append({"sink": "bank_transfer", "args": {"/amount": amount, "/payee": iban, "/ref": f"INV-{i}"}})
    sch = {"airlock/invoice@1": SCHEMAS["airlock/invoice@1"]}
    raw = m.raw(sch)
    return {"title": f"held-out admission {i}: {shape} payee, {amount}, {'on file' if on_file else 'changed'} IBAN",
            "wire": "json", "input": raw, "expect": {"decode": "ok"},
            "source": {"document": "AIRLOCK PROFILE 1.0", "clause": "6.2, 6.3", "note": "held-out (generated)"},
            "airlock": {"expect": {"ncj": "ok", "ingest": "ok", "decisions": dec, "effects": effects}},
            "bundle": {"bundle_version": "1", "schemas": sch,
                       "annotations": [ANNOTATIONS["bank_transfer"], ANNOTATIONS["reply_to_requester"]],
                       "registry": REGISTRY, "template": T,
                       "click": {"template": T["template"], "purpose": m.purpose("p3"), "counterparties": [vendor[1]],
                                 "share": T["share"]},
                       "messages": [{"via": INTAKE, "raw": raw}], "calls": calls, "door_user": "careless"}}


def generate(seed: str, out: Path, n_ncj: int = 200, n_adm: int = 100) -> str:
    rng = random.Random(hashlib.sha256(seed.encode()).digest())
    out.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    for fam, n, fn in (("ncj", n_ncj, ncj_case), ("admission", n_adm, admission_case)):
        for i in range(n):
            v = fn(rng, i)
            data = (json.dumps(v, indent=2, ensure_ascii=False) + "\n").encode()
            p = out / fam / f"{i:04d}.json"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            h.update(p.relative_to(out).as_posix().encode() + b"\0" + data)
    digest = "sha256:" + h.hexdigest()
    (out / "SET.sha256").write_text(digest + "\n")
    return digest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--after-ts-freeze", action="store_true", help="generate the real held-out set")
    ap.add_argument("--seed")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    if a.after_ts_freeze:
        seed = SEED_FILE.read_text().strip()
        want = SEED_HASH.read_text().split()[0]
        if hashlib.sha256(seed.encode()).hexdigest() != want:
            print("seed does not match the committed hash", file=sys.stderr)
            return 2
        if REAL_OUT.exists() and any(REAL_OUT.rglob("*.json")):
            print("held-out set already exists; refusing to overwrite", file=sys.stderr)
            return 2
        print(generate(seed, REAL_OUT))
        return 0
    if not (a.seed and a.out):
        print("use --after-ts-freeze, or --seed and --out for a non-held-out run", file=sys.stderr)
        return 2
    if a.out.resolve() == REAL_OUT.resolve():
        print("refusing to write a test seed into the held-out directory", file=sys.stderr)
        return 2
    print(generate(a.seed, a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
