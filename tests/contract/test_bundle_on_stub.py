"""Drive the example vector bundle through the stubs (the reference data-driven runner for P8 bundles)
and check its expectations plus the P0.4 log contract."""
import json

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


def test_example_bundle_expectations_hold_on_stub(example):
    vec = example("vector-bundle.example.json")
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
    _, tools, _, _, decisions = run_bundle(example("vector-bundle.example.json"), str(tmp_path))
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
