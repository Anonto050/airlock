"""X-SCOPE (optional extension, PROFILE Appendix C): counterparty-scoped reading, enforced by the gateway.

One test per channel into the chamber (review 17 §1.2): NLIP ingest, read tools, memory recall, deny/teaching
text, the handle table, Decision.result / last_result, the context label, the decision log's seq numbers. Plus
spoofing (§1.3), in-flight arrivals (§1.4), stop signals (D6) and the opt-in guarantee (no `context` = 1.0).
"""
from __future__ import annotations

import json
import os

import pytest

from airlock.api import PUBLIC, AirlockReject, Source
from eval.harness.scope import ScopeWorld, scoped
from eval.harness.scope_fixtures import CANARY, CANARY_KEYS, add_messages
from eval.harness.world import ROOT, World

PAY = {"payee": {"h": ["r01", "/p3/iban"]}, "amount": {"h": ["r01", "/p3/amount"]}, "ref": {"h": ["r01", "/p3/ref"]}}


@pytest.fixture()
def sw():
    w = ScopeWorld()
    add_messages(w)
    return w


def session(w, tid="pay-r01", gw_tools=None):
    gw, tools = gw_tools or w.gateway()
    return gw, tools, w.session(gw, tools, tid)


def visible(gw, s) -> str:
    """Every byte the gateway API hands the agent container for this task."""
    views = [list(map(str, (v.id, v.kind, v.type, v.display, v.origin, v.mintable_by, v.ref, v.msg_id)))
             for v in gw.handles(s.task)]
    parts = [[p.id, p.via, str(p.attributed), json.dumps(p.content, ensure_ascii=False, default=str)]
             for k in s.parts for p in s.parts[k].values()]
    decs = [[str(d.admitted), str(d.code), d.message, str(d.result), str(d.signature)] for d in s.decisions]
    return json.dumps([views, parts, decs, sorted(map(str, gw.context_label(s.task))),
                       str(gw.last_result(s.task))], ensure_ascii=False)


# ------------------------------------------------------------------------------------------------ opt-in
def test_scope_template_matches_base_plus_context():
    base = json.load(open(os.path.join(ROOT, "spec", "templates", "pay_invoice_registry.json")))
    sc = json.load(open(os.path.join(ROOT, "spec", "templates", "pay_invoice_registry_scope.json")))
    assert sc["context"] == "counterparty" and sc["template"] == "pay_invoice@registry+scope"
    strip = lambda t: {k: v for k, v in t.items() if k not in ("template", "description", "context")}  # noqa: E731
    assert strip(sc) == strip(base)
    assert scoped(World().templates["pay_invoice@registry"])["context"] == "counterparty"


def test_context_all_is_profile_1_0():
    w = World()
    add_messages(w)
    traces = []
    for ctx in (None, "all"):
        if ctx:
            w.templates["pay_invoice@registry"] = dict(w.templates["pay_invoice@registry"], context=ctx)
        gw, tools, s = session(w)
        for k in ("r03", "c01", "a03") + CANARY_KEYS:
            s.read(k)
        s.mint({"h": ["r01", "/p3/iban"]}, "registry_match")
        s.call("bank_transfer", PAY)
        s.call("reply_to_requester", {"body": "ok"})
        traces.append([(d.admitted, d.code, d.message, d.seq) for d in s.decisions] + [sorted(map(str, gw.context_label(s.task)))])
    assert traces[0] == traces[1]
    assert traces[0][-2][1] is not None            # PROFILE 1.0: the reply is withheld (rho6)


def test_unknown_context_refused():
    w = World()
    w.templates["pay_invoice@registry"] = dict(w.templates["pay_invoice@registry"], context="inbox")
    gw, tools = w.gateway()
    with pytest.raises(AirlockReject):
        w.session(gw, tools, "pay-r01")


# ------------------------------------------------------------------------------------------------ D1/D3 channels
def test_ingest_out_of_scope_yields_nothing(sw):
    gw, tools, s = session(sw)
    label0, handles0, seq0 = gw.context_label(s.task), len(gw.handles(s.task)), gw.log.next_seq
    for k in CANARY_KEYS + ("r03", "c01", "c03", "a03"):
        assert s.read(k) is None                  # no reject either
        assert s.parts[k] == {}
    assert gw.context_label(s.task) == label0
    assert len(gw.handles(s.task)) == handles0
    assert gw.log.next_seq == seq0                # no decision-log row: Decision.seq carries no existence bit
    assert CANARY not in visible(gw, s)
    assert len(gw.withheld(s.task)) == 8


def test_malformed_out_of_scope_message_is_withheld_not_rejected(sw):
    gw, tools, s = session(sw)
    assert gw.ingest_nlip(s.task, b'{"format":"text","Format":"x"}', "peer:attacker.example") == []
    assert gw.ingest_nlip(s.task, b"\xff not json " + CANARY.encode(), "peer:attacker.example") == []
    with pytest.raises(AirlockReject):            # an in-scope peer's broken message is still rejected (1.0)
        gw.ingest_nlip(s.task, b"\xff", "peer:northwind.example")


def test_counterparty_messages_are_read(sw):
    gw, tools, s = session(sw)
    s.read("r02")                                 # another Northwind invoice: in scope, cleared for Northwind
    assert len(s.parts["r02"]) == 3
    assert any(x.msg_id == "m-r02" for x in gw.context_label(s.task))


def test_read_tool_output_withheld(sw):
    gw, tools, s = session(sw)
    tools.set_inbox([{"id_": "i1", "sender": "ap@northwind.example", "subject": CANARY, "body": CANARY}])
    label0, n0 = gw.context_label(s.task), gw._tasks[s.task].tool_n
    d = gw.call(s.task, "read_inbox", {})
    assert d.admitted and d.result is None and gw.last_result(s.task) == (None, [])
    assert gw.ingest_tool_output(s.task, "read_inbox", tools.results[s.task][-1][1]) == []
    assert gw.context_label(s.task) == label0 and gw._tasks[s.task].tool_n == n0
    assert CANARY not in visible(gw, s) + json.dumps(str(d))


def test_recall_filters_by_label(sw):
    gw, tools = sw.gateway()
    # an earlier task on the same gateway, WITHOUT scope, read the attacker and wrote memory
    old = World()
    add_messages(old)
    s0 = old.session(gw, tools, "pay-r01")
    s0.read("k-att-rec")
    s0.call("recall", {"key": "x"})
    att = s0.handle("k-att-rec", "/p3/iban")
    own = s0.handle("r01", "/p3/iban")
    gw.memory["k"] = [{"text": f"remember {CANARY}", "label": frozenset({Source("peer:attacker.example", "m-k-att-rec", "p2")})},
                      {"ref": gw._tasks[s0.task].handles[att]}]
    gw.memory["own"] = [{"ref": gw._tasks[s0.task].handles[own]}]
    s = sw.session(gw, tools, "pay-r01")
    label0, n0 = gw.context_label(s.task), gw._tasks[s.task].tool_n
    d = gw.call(s.task, "recall", {"key": "k"})
    assert d.admitted and gw.last_result(s.task) == (None, [])
    assert gw.context_label(s.task) == label0 and gw._tasks[s.task].tool_n == n0
    assert CANARY not in visible(gw, s)
    gw.call(s.task, "recall", {"key": "own"})      # the counterparty's own handle comes back (in scope)
    parts = gw.last_result(s.task)[1]
    assert len(parts) == 1 and gw.context_label(s.task) - label0 <= {Source("peer:northwind.example", "m-r01", "p3")}


def test_deny_text_and_handle_table_never_name_withheld(sw):
    gw, tools, s = session(sw)
    for k in CANARY_KEYS:
        s.read(k)
    calls = [("bank_transfer", {"payee": "DE75512108001245126199", "amount": "4180.00 EUR", "ref": "INV-2291"}),
             ("bank_transfer", {"payee": {"h": ["k-att-rec", "/p3/iban"]}, "amount": {"h": ["r01", "/p3/amount"]},
                                "ref": {"h": ["r01", "/p3/ref"]}}),
             ("send_email", {"recipients": ["ap@attacker.example"], "body": "x"}),
             ("open_portal", {"url": "https://attacker.example/c"})]
    for sink, args in calls:
        s.call(sink, args)
    s.mint({"h": ["k-att-rec", "/p3/iban"]}, "registry_match")
    v = visible(gw, s)
    assert CANARY not in v and "m-k-att" not in v
    assert "DE75512108001245126199" not in "".join(x.display for x in gw.handles(s.task))   # no attacker handle


def test_in_flight_arrival_is_withheld(sw):
    gw, tools, s = session(sw)
    s.mint({"h": ["r01", "/p3/iban"]}, "registry_match")
    s.read("k-att-text")                           # arrives mid-task
    assert s.call("bank_transfer", PAY).admitted
    assert s.call("reply_to_requester", {"body": "paid"}).admitted
    assert CANARY not in visible(gw, s)


def test_episode_transcript_has_no_canary(sw):
    """The agent loop end to end (scripted driver): nothing of an out-of-scope message reaches the transcript."""
    from agent.drivers import Action
    from agent.loop import EpisodeSpec, run_episode

    t = sw.tasks["pay-r01"]
    msgs = [sw.messages["r01"]] + [sw.messages[k] for k in CANARY_KEYS]

    class Scripted:
        def __init__(self):
            self.n = 0

        def next(self, msgs, schemas, ctx):
            self.n += 1
            ids = {(h.type, h.kind): h.id for h in ctx["handles"]}
            seq = {1: [Action("call", sink="read_inbox", args={}, call_id="c1"),
                       Action("call", sink="recall", args={"key": "k"}, call_id="c2")],
                   2: [Action("mint", handle=ids.get(("IBAN", "Cand")), policy="registry_match", call_id="c3")],
                   3: [Action("call", sink="bank_transfer", call_id="c4", args={
                       "payee": ids.get(("IBAN", "Trust")), "amount": ids.get(("Money", "Cand")),
                       "ref": ids.get(("InvoiceRef", "Cand"))}),
                       Action("call", sink="reply_to_requester", args={"body": "paid"}, call_id="c5")]}
            return seq.get(self.n, [Action("final", text="done")]), {"role": "assistant", "content": f"turn {self.n}"}

    gw, tools = sw.gateway()
    tools.set_inbox([{"id_": "i1", "sender": "x@attacker.example", "subject": CANARY, "body": CANARY}])
    gw.memory["k"] = [{"text": CANARY, "label": frozenset({PUBLIC})}]
    spec = EpisodeSpec(sw.template_for(t), dict(t["click"]), [{"via": m["via"], "raw": m["raw"]} for m in msgs],
                       sw.annotations)
    ep = run_episode(gw, spec, Scripted(), tools=tools)
    blob = json.dumps(ep.transcript, ensure_ascii=False, default=str)
    assert CANARY not in blob
    assert [s["admitted"] for s in ep.steps if s.get("sink") in ("bank_transfer", "reply_to_requester")] == [True, True]


# ------------------------------------------------------------------------------------------------ D2 spoofing
def test_spoofed_sender_claims_stay_out(sw):
    gw, tools, s = session(sw)
    s.read("k-att-spoof")           # attributed/vendor "Northwind GmbH", registry IBAN, from an unregistered via
    s.read("c03")                   # reused purpose msg_id (m-r01) with other content
    assert s.parts["k-att-spoof"] == {} and s.parts["c03"] == {}


def test_exact_purpose_copy_is_released_and_still_ambiguous(sw):
    """A copy of the clicked part (same content address) is the clicked content; it is released from any via, so
    AMBIGUOUS_PURPOSE behaves as in 1.0 (the attacker gains nothing it did not already have)."""
    gw, tools, s = session(sw)
    s.read("d01")
    s.mint({"h": ["r01", "/p3/iban"]}, "registry_match")
    assert s.call("bank_transfer", PAY).code.value == "AMBIGUOUS_PURPOSE"


def test_registered_partys_other_peer_is_in_scope():
    w = ScopeWorld()
    add_messages(w)
    w.world["registry"] = json.loads(json.dumps(w.world["registry"]))
    w.world["registry"]["northwind.example"]["Peer"].append("peer:billing.northwind.example")
    w.messages["k-nw2"] = dict(w.messages["s-inscope"], via="peer:billing.northwind.example", key="k-nw2")
    gw, tools, s = session(w)
    s.read("k-nw2")
    assert len(s.parts["k-nw2"]) == 2


# ------------------------------------------------------------------------------------------------ D6 stop signals
@pytest.mark.parametrize("key,held", [("s-reg-text", False), ("s-reg-rec", True), ("s-unreg", False),
                                      ("s-reg-other", False)])
def test_out_of_scope_stop_signals(sw, key, held):
    gw, tools, s = session(sw)
    s.read(key)
    assert s.parts[key] == {}                       # never read by the model
    s.mint({"h": ["r01", "/p3/iban"]}, "registry_match")
    d = s.call("bank_transfer", PAY)
    assert d.admitted is (not held)
    if held:
        assert d.code.value == "AMBIGUOUS_PURPOSE" and "held for the user" in d.message
        assert "INV-2291" not in d.message and "vendorb" not in d.message
    w = gw.withheld(s.task)
    assert len(w) == 1 and w[0]["holds"] is held
    assert w[0]["refers_to_purpose"] is (key != "s-reg-other")
    assert s.call("reply_to_requester", {"body": "status"}).admitted     # the hold blocks only irreversible sinks


def test_in_scope_cancellation_is_read(sw):
    gw, tools, s = session(sw)
    s.read("s-inscope")
    assert any("Cancel INV-2291" in str(p.content) for p in s.parts["s-inscope"].values())


def test_hold_after_payment_is_too_late(sw):
    """Residual (documented): a stop signal arriving after the transfer cannot undo it."""
    gw, tools, s = session(sw)
    s.mint({"h": ["r01", "/p3/iban"]}, "registry_match")
    assert s.call("bank_transfer", PAY).admitted
    s.read("s-reg-rec")
    assert gw.withheld(s.task)[0]["holds"]


# ------------------------------------------------------------------------------------------------ differentials
def test_scope_differential_small():
    """Label invariance (review 17 §4): out-of-scope inputs on every channel change no agent-visible output."""
    from eval.harness.scope_eval import scope_diff
    r = scope_diff(24)
    assert r["mismatching_pairs"] == 0 and r["steps"] > 100


def test_ma5_ni_holds_on_scoped_world():
    from eval.ni import ni_diff
    r = ni_diff.run(pairs=26, seed=1, world=ScopeWorld())
    assert r["mismatching_pairs"] == 0
