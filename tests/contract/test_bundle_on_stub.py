"""Drive a vector bundle through the selected implementation (the reference data-driven runner for P8 bundles)
and check its expectations plus the P0.4 log contract.

With AIRLOCK_IMPL=stub (default) the bundle is `fixtures/stub-bundle.json`: the original contracts-v1 example,
manifest-less, which only the stub's canned semantics classify as a record. With AIRLOCK_IMPL=real it is the
contract example `examples/vector-bundle.example.json` (= WP-A public vector admission/01, PROFILE N4/N6).
Changed in the Phase 2 fix round (WP-A, logged in docs-dev/contract-requests/wp-a.md R1)."""
import json
import os
from pathlib import Path

from airlock import _impl
from airlock._stubs import HashChainLog, StubDoorUser


def run_bundle(vec, log_dir=None):
    b = vec["bundle"]
    tools = _impl.make_tools(b["annotations"], log_dir)
    gw = _impl.make_gateway({"registry": b["registry"], "annotations": b["annotations"],
                             "schemas": b["schemas"], "tools": tools, "log_dir": log_dir})
    task = gw.start_task(b["template"], b["click"])
    gw.set_door_user(task, StubDoorUser(b.get("door_user", "careless") != "refuse"))
    parts = [p for m in b["messages"] for p in gw.ingest_nlip(task, m["raw"].encode(), m["via"])]

    def resolve(v):
        if isinstance(v, list):
            return [resolve(x) for x in v]
        if isinstance(v, dict) and "$handle" in v:
            ref = v["$handle"].removeprefix("h-of:")
            return {"$handle": next(h.id for h in gw.handles(task) if h.ref == ref)}
        return v

    decisions = []
    for step in b["calls"]:
        if "mint" in step:
            d = gw.mint(task, resolve({"$handle": step["mint"]})["$handle"], step["policy"])
        else:
            d = gw.call(task, step["sink"], {k: resolve(v) for k, v in step["args"].items()})
        decisions.append((step["k"], d))
    return gw, tools, task, parts, decisions


FIXTURES = Path(__file__).resolve().parent / "fixtures"


def bundle_for_mode(example):
    if os.environ.get("AIRLOCK_IMPL", "stub") == "real":
        return example("vector-bundle.example.json")
    return json.loads((FIXTURES / "stub-bundle.json").read_text(encoding="utf-8"))


def test_example_bundle_expectations_hold_on_stub(example):
    vec = bundle_for_mode(example)
    exp = vec["airlock"]["expect"]
    gw, tools, task, parts, decisions = run_bundle(vec)
    got_parts = {p.id: p for p in parts}
    for e in exp["parts"]:
        p = got_parts[e["id"]]
        assert p.kind == e["kind"]
        if "attributed" in e:
            assert p.attributed == e["attributed"]
    by_k = dict(decisions)
    for e in exp["decisions"]:
        d = by_k[e["call"]]
        assert d.admitted == e["admitted"]
        assert (d.code.value if d.code else None) == e.get("code")
    assert [{"sink": r["sink"], "args": r["args"]} for r in tools.effects()] == exp["effects"]
    assert any(s.via == "peer:ap-intake.acme" for s in gw.context_label(task))


def test_logs_match_effect_log_schema_and_chain(tmp_path, example, validator):
    _, tools, _, _, decisions = run_bundle(bundle_for_mode(example), str(tmp_path))
    v = validator("effect-log.schema.json")
    for name in ("decisions.jsonl", "effects.jsonl"):
        rows = [json.loads(l) for l in (tmp_path / name).read_text().splitlines()]
        assert rows and HashChainLog.verify(rows)
        for r in rows:
            v.validate(r)
        tampered = [dict(r) for r in rows]
        tampered[0]["task"] = "t-evil"
        assert not HashChainLog.verify(tampered)
    eff = tools.effects()
    admitted_call = next(d for k, d in decisions if k == 2)
    assert len(eff) == 1 and eff[0]["decision_seq"] == admitted_call.seq


def test_contract_example_is_profile_conformant(example, validator):
    """The contract example carries a manifest at unit 1 listing its record (PROFILE N4/N6), and is the same
    bundle as WP-A's public vector admission/01."""
    vec = example("vector-bundle.example.json")
    validator("vector.schema.json").validate(vec)
    raw = json.loads(vec["bundle"]["messages"][0]["raw"])
    assert raw["submessages"][0]["label"] == "airlock:manifest"
    listed = {p["id"]: p for p in raw["submessages"][0]["content"]["parts"]}
    assert listed["p3"]["kind"] == "record" and listed["p3"]["idx"] == 3
    assert vec["bundle"]["click"]["purpose"]["part"] == "p3"
    public = Path(__file__).resolve().parents[2] / "spec/vectors/public/admission/01-pay-invoice-registry.json"
    if public.is_file():
        assert json.loads(public.read_text(encoding="utf-8"))["bundle"] == vec["bundle"]
