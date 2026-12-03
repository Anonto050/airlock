"""Validate every spec artefact (A4 done-criterion). Exit 0 iff all checks pass.

    PYTHONPATH=py:. python spec/tools/validate_vectors.py [-q]

Checks:
1. every schema under spec/schemas and spec/contracts is a valid JSON Schema 2020-12;
2. every vector under spec/vectors/{public,imported} validates against spec/contracts/vector.schema.json
   (old-format nlipsy cases load unchanged);
3. every template in spec/templates and every bundle template/click validates against task.schema.json, and
   every bundle annotation against sink-annotations.schema.json; bundle schemas are valid JSON Schemas;
4. NCJ verdicts: `airlock.expect.ncj` equals what airlock_ncj returns on the vector input (and, for bundles, on
   every message);
5. bundle self-consistency: the click purpose digest is the N3 digest of the named part's content (unless the
   vector expects an ingest refusal), and every `expect.decisions[].call` names a step `k`;
6. imported nlipsy cases: the mapping file covers every json message case and agrees with NCJ.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "spec"
sys.path.insert(0, str(ROOT / "py"))
from airlock_ncj import digest, make_canon_parser  # noqa: E402


def load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def all_schemas() -> dict[str, dict]:
    out = {}
    for p in sorted((SPEC / "contracts").glob("*.schema.json")) + sorted((SPEC / "schemas").rglob("*.schema.json")):
        out[str(p.relative_to(SPEC))] = load(p)
    return out


def registry(schemas: dict[str, dict]) -> Registry:
    return Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values() if "$id" in s)


def validators():
    schemas = all_schemas()
    reg = registry(schemas)

    def v(rel: str, ref: str | None = None):
        s = schemas[rel]
        if ref:
            s = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": s["$id"] + ref}
        return Draft202012Validator(s, registry=reg)
    return schemas, v


def part_content(msg: dict, part: str):
    if part == "p0":
        return msg.get("content")
    if part.startswith("p") and part[1:].isdigit():
        subs = msg.get("submessages") or []
        k = int(part[1:])
        if 1 <= k <= len(subs):
            return subs[k - 1].get("content")
    raise KeyError(part)


def raw_bytes(v: dict) -> bytes | None:
    if "input" in v:
        return v["input"].encode("utf-8")
    if "input_hex" in v:
        return bytes.fromhex(v["input_hex"])
    return None


def check(quiet: bool = False) -> list[str]:
    errs: list[str] = []
    schemas, V = validators()
    for rel, s in schemas.items():
        try:
            Draft202012Validator.check_schema(s)
        except Exception as e:  # noqa: BLE001
            errs.append(f"{rel}: invalid schema: {e}")
    vec_v = V("contracts/vector.schema.json")
    tpl_v = V("schemas/airlock/1.0/task.schema.json")
    click_v = V("schemas/airlock/1.0/task.schema.json", "#/$defs/click")
    ann_v = V("schemas/airlock/1.0/sink-annotations.schema.json")
    ncj = make_canon_parser()

    for p in sorted((SPEC / "templates").rglob("*.json")):
        if p.name.startswith(("annotations", "registry")):
            continue
        for e in tpl_v.iter_errors(load(p)):
            errs.append(f"{p.relative_to(ROOT)}: {e.message}")
    for a in load(SPEC / "templates" / "annotations.s1.json"):
        for e in ann_v.iter_errors(a):
            errs.append(f"annotations.s1.json[{a.get('name')}]: {e.message}")

    n = 0
    # merge M2 (wp-d.md #5): WP-D's minimised NCJ fuzz findings are conformance vectors too (not the disarm ones).
    found_ncj = sorted((ROOT / "eval" / "fuzz" / "found" / "ncj").glob("*.json"))
    for p in sorted((SPEC / "vectors").rglob("*.json")) + found_ncj:
        rel = p.relative_to(ROOT)
        if p.name == "nlipsy_to_ncj.json" or "heldout" in p.parts:
            continue
        v = load(p)
        n += 1
        for e in vec_v.iter_errors(v):
            errs.append(f"{rel}: {e.message} at {list(e.absolute_path)}")
        exp = v.get("airlock", {}).get("expect", {})
        raw = raw_bytes(v)
        if "ncj" in exp and raw is not None and v.get("wire", "json") == "json":
            r = ncj.parse(raw)
            got = "ok" if r.ok else r.code.value
            if got != exp["ncj"]:
                errs.append(f"{rel}: NCJ says {got}, vector expects {exp['ncj']} ({r.detail})")
        b = v.get("bundle")
        if not b:
            continue
        for e in tpl_v.iter_errors(b["template"]):
            errs.append(f"{rel}: bundle.template: {e.message}")
        for e in click_v.iter_errors(b["click"]):
            errs.append(f"{rel}: bundle.click: {e.message}")
        for a in b["annotations"]:
            for e in ann_v.iter_errors(a):
                errs.append(f"{rel}: annotation {a.get('name')}: {e.message}")
        for sid, s in b["schemas"].items():
            try:
                Draft202012Validator.check_schema(s)
            except Exception as e:  # noqa: BLE001
                errs.append(f"{rel}: bundle schema {sid}: {e}")
        parsed = []
        for m in b["messages"]:
            r = ncj.parse(m["raw"].encode("utf-8"))
            if not r.ok and exp.get("ingest") not in ("AIRLOCK_CANON_DUP", "AIRLOCK_CANON_INVALID"):
                errs.append(f"{rel}: bundle message not NCJ-valid: {r.detail}")
            parsed.append(r.value)
        if exp.get("ingest", "ok") == "ok":
            pur = b["click"]["purpose"]
            found = False
            for msg in parsed:
                if not msg:
                    continue
                subs = msg.get("submessages") or []
                man = subs[0]["content"] if subs and subs[0].get("label") == "airlock:manifest" else None
                mid = man["msg_id"] if man else msg.get("label")
                if mid == pur["msg_id"]:
                    try:
                        found = found or digest(part_content(msg, pur["part"])) == pur["digest"]
                    except KeyError:
                        pass
            if not found:
                errs.append(f"{rel}: click.purpose does not match any message part's digest")
        ks = {c["k"] for c in b["calls"]}
        if [c["k"] for c in b["calls"]] != list(range(len(b["calls"]))):
            errs.append(f"{rel}: calls[].k must be 0..n-1 in order")
        for d in exp.get("decisions", []):
            if d["call"] not in ks:
                errs.append(f"{rel}: decision for unknown step {d['call']}")
        for name in b["template"].get("sinks", {}):
            if name not in {a["name"] for a in b["annotations"]}:
                errs.append(f"{rel}: template sink {name} has no annotation in the bundle")

    mapping_p = SPEC / "vectors" / "imported" / "nlipsy" / "nlipsy_to_ncj.json"
    if mapping_p.exists():
        mapping = load(mapping_p)["cases"]
        base = mapping_p.parent
        for f in sorted(base.rglob("*.json")):
            if f == mapping_p:
                continue
            v = load(f)
            key = str(f.relative_to(base))
            if v.get("kind") == "exchange" or v.get("wire") != "json" or "input" not in v:
                continue
            if key not in mapping:
                errs.append(f"nlipsy mapping lacks {key}")
                continue
            r = ncj.parse(v["input"].encode())
            got = "ok" if r.ok else r.code.value
            if got != mapping[key]["ncj"]:
                errs.append(f"nlipsy {key}: NCJ says {got}, mapping says {mapping[key]['ncj']}")
    if not quiet:
        print(f"validate_vectors: {n} vectors, {len(errs)} problem(s)")
    return errs


def main() -> int:
    errs = check("-q" in sys.argv)
    for e in errs:
        print("FAIL", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
