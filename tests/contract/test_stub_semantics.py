"""Merge additions to the stub (CHANGELOG-spec.md): N3 string digests, manifest reading, Decision.result, propose."""
import json

from airlock import _stubs, api

VEC = "spec/vectors/public/admission/01-pay-invoice-registry.json"


def test_stub_digest_follows_n3_for_strings():
    p = _stubs.StubCanonParser()
    assert p.digest("abc") == _stubs.sha256_digest(b"abc")
    assert p.digest({"a": 1}) == _stubs.sha256_digest(b'{"a":1}')


def test_stub_reads_manifest_and_matches_public_vector_digests():
    b = json.load(open(VEC))["bundle"]
    gw = _stubs.make_gateway({"registry": b["registry"], "schemas": b["schemas"], "annotations": b["annotations"]})
    t = gw.start_task(b["template"], b["click"])
    parts = gw.ingest_nlip(t, b["messages"][0]["raw"].encode(), b["messages"][0]["via"])
    ids = [p.id for p in parts]
    assert ids == ["p0", "p2", "p3"]                                   # manifest is not a part; listed ids kept
    rec = next(p for p in parts if p.id == "p3")
    assert rec.kind == "record" and rec.schema == "airlock/invoice@1"
    assert rec.digest == b["click"]["purpose"]["digest"] and rec.attributed
    assert b["click"]["purpose"]["msg_id"] == "m-7f3a"


def test_stub_decision_result_and_propose():
    tools = _stubs.make_tools([{"name": "s", "x-nlip-effect": "none", "inputSchema": {"type": "object"}}])
    gw = _stubs.make_gateway({"tools": tools})
    t = gw.start_task({"template": "x", "sinks": {"s": {}}}, {"template": "x", "purpose": {}, "counterparties": [], "share": []})
    d = gw.call(t, "s", {})
    assert d.admitted and d.result == {"ok": True, "sink": "s"}
    assert isinstance(gw, api.Gateway)
    gw.ingest_nlip(t, b'{"format":"text","subformat":"english","content":"x"}', "peer:a")
    hv = gw.propose(t, "p0", {"IBAN": ["DE1", "DE2"]})
    assert [h.kind for h in hv] == ["Prop", "Prop"]
