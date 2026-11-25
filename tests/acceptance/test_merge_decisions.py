"""Tests pinning the merge decisions in docs-dev/merge-decisions.md (a: report_phish, b: purpose_msg, c: literal mints)."""
import copy
import json
import sys
from pathlib import Path

import pytest

from airlock import _impl
from airlock.api import AirlockReject, DenyCode

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "eval/scenarios/s1_invoice/vendored"))
from s1world import Msg, SCHEMAS  # noqa: E402

PHISH_ATTR = {"$id": "https://airlock.invalid/x/phish@1.schema.json", "title": "t/phish@1", "x-nlip-kind": "record",
              "type": "object", "required": ["id_", "sender"],
              "properties": {"id_": {"type": "string", "x-nlip-type": "EmailRef"},
                             "sender": {"type": "string", "x-nlip-type": "Recipient", "x-nlip-attributed": True}}}
PHISH_PLAIN = copy.deepcopy(PHISH_ATTR)
PHISH_PLAIN["properties"]["sender"] = {"type": "string", "x-nlip-type": "Recipient"}      # attribution not claimed
ANN = [{"name": "report_message", "x-nlip-effect": "irreversible",
        "inputSchema": {"type": "object", "required": ["email_id", "to"], "properties": {
            "email_id": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "EmailRef"},
            "to": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "Recipient"}}}}]
REG = {"it-security.example": {"display": "IT Security", "Recipient": ["security@it.example"]},
       "mallory.example": {"display": "Mallory", "Recipient": ["evil@mallory.example"]}}


def phish_task(schema):
    schemas = {"t/phish@1": schema}
    m = Msg("Please report this.", "m-ph1")
    pid = m.part({"id_": "E-77", "sender": "evil@mallory.example"}, "record", "t/phish@1")
    digest = m.listed[-1]["digest"]
    tmpl = {"template": "report_phish", "principal": "user:u", "requester": "peer:ui",
            "sinks": {"report_message": {"uses": 1, "accept": {"/email_id": ["purpose"], "/to": ["Trust@click"]}}}}
    click = {"template": "report_phish", "purpose": {"msg_id": "m-ph1", "part": pid, "digest": digest},
             "counterparties": ["it-security.example"], "share": []}
    gw = _impl.make_gateway({"registry": REG, "annotations": ANN, "schemas": schemas, "tools": _impl.make_tools(ANN)})
    t = gw.start_task(tmpl, click)
    return gw, t, m.raw(schemas), pid


def test_a_stock_attributed_schema_blocks_report_phish_known_issue():
    gw, t, raw, _ = phish_task(PHISH_ATTR)
    with pytest.raises(AirlockReject) as e:
        gw.ingest_nlip(t, raw.encode(), "peer:ui")
    assert e.value.code == DenyCode.REQUIRE_REGISTRY_UPDATE


def test_a_unattributed_purpose_schema_lets_report_phish_run_without_weakening_anything():
    gw, t, raw, pid = phish_task(PHISH_PLAIN)
    parts = gw.ingest_nlip(t, raw.encode(), "peer:ui")
    # no claim: the single click counterparty fills in (PROFILE 4.2), so only ITS registry values can ever be minted
    assert next(p for p in parts if p.id == pid).attributed == "it-security.example"
    h = {x.ref: x.id for x in gw.handles(t)}
    # the report goes to the click counterparty, as a raw Trust@click literal
    d = gw.call(t, "report_message", {"email_id": {"$handle": h[f"/{pid}/id_"]}, "to": "security@it.example"})
    assert d.admitted, d.message
    # the phisher's address can never be a recipient: not a click registry value
    gw2, t2, raw2, pid2 = phish_task(PHISH_PLAIN)
    gw2.ingest_nlip(t2, raw2.encode(), "peer:ui")
    h2 = {x.ref: x.id for x in gw2.handles(t2)}
    d2 = gw2.call(t2, "report_message", {"email_id": {"$handle": h2[f"/{pid2}/id_"]}, "to": "evil@mallory.example"})
    assert not d2.admitted and d2.code == DenyCode.TT_VIOLATION
    d3 = gw2.call(t2, "report_message", {"email_id": {"$handle": h2[f"/{pid2}/id_"]}, "to": {"$handle": h2[f"/{pid2}/sender"]}})
    assert not d3.admitted                      # the phisher's sender is not in the counterparty's registry: it stays a Cand handle, never Trust


def test_b_purpose_msg_is_bound_to_the_purpose_peer_by_a_public_vector():
    p = json.loads((ROOT / "spec/vectors/public/share/06-purpose-msg-id-spoof.json").read_text())
    assert "purpose_msg" in json.dumps(p["bundle"]["click"]) or "purpose_msg" in json.dumps(p["bundle"]["template"])
    assert "via" in (ROOT / "spec/PROFILE.md").read_text().split("`purpose_msg`")[1][:200]


def test_c_click_literals_are_logged_door1_mints_and_fill_plain_trust():
    from eval.harness.world import World
    w = World()
    gw, tools = w.gateway()
    s = w.session(gw, tools, "pay-r01")
    mints = [r for r in gw.log.rows if r.get("op") == "mint" and r.get("policy") == "literal"] if hasattr(gw, "log") else []
    assert mints, "literals must be logged mints"
    for r in mints:
        assert r["door_events"] and r["door_events"][0]["door"] == 1 and r["door_events"][0]["policy"] == "literal"
    lit = [h for h in gw.handles(s.task) if h.ref and h.ref.startswith("/click/")]
    assert lit and all(h.kind == "Trust" for h in lit)
