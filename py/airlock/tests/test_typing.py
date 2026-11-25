"""B4/B5: T-CALL, T-MINT (DOOR 1), T-LIT, T-EXT, where, P1/P2/P4/P7, with >= 1 positive and negative each."""
import copy

import pytest

from airlock import fixtures as F
from airlock.api import AirlockReject, DenyCode, EffectSignature


def code(d):
    return d.code.value if d.code else None


def ready(env, **kw):
    e = env(**kw)
    e.ingest()
    return e


# ---- T-CALL handles-only, kinds, types --------------------------------------------------------------
def test_raw_value_at_authority_socket_denied_with_teaching(env):
    e = ready(env)
    d = e.call("bank_transfer", payee="DE00111122223333", amount=e.h("/p3/amount"), ref=e.h("/p3/ref"))
    assert code(d) == "TT_VIOLATION"
    assert "got a raw value" in d.message and "available:" in d.message and "DE0011" not in d.message


def test_cand_payee_needs_mint(env):
    e = ready(env)
    assert code(e.pay()) == "TT_VIOLATION"
    assert e.mint("/p3/iban").admitted
    d = e.pay()
    assert d.admitted and d.signature == EffectSignature("bank_transfer", frozenset({
        ("/payee", "DE89370400440532013000"), ("/amount", "4180.00 EUR"), ("/ref", "INV-2291")}))


def test_unknown_handle_and_type_mismatch(env):
    e = ready(env)
    e.mint("/p3/iban")
    assert code(e.call("bank_transfer", payee={"$handle": "hzzzzzzzzzz"}, amount=e.h("/p3/amount"),
                       ref=e.h("/p3/ref"))) == "UNKNOWN_HANDLE"
    assert code(e.call("bank_transfer", payee=e.h("/p3/iban"), amount=e.h("/p3/ref"),
                       ref=e.h("/p3/ref"))) == "TT_VIOLATION"


def test_prop_never_fits_a_socket_and_mints_only_into_registry_closure(env):
    e = ready(env)
    views = e.gw.propose(e.task, "p2", {"IBAN": ["DE00111122223333", "DE89370400440532013000"]})
    bad, good = views
    assert bad.kind == good.kind == "Prop"
    tmpl = copy.deepcopy(F.PAY_INVOICE)
    tmpl["sinks"]["bank_transfer"]["accept"]["/payee"] = ["Trust", "Prop", "Cand"]
    e2 = ready(env, template=tmpl)
    p = e2.gw.propose(e2.task, "p2", {"IBAN": "DE89370400440532013000"})[0]
    d = e2.call("bank_transfer", payee={"$handle": p.id}, amount=e2.h("/p3/amount"), ref=e2.h("/p3/ref"))
    assert code(d) == "TT_VIOLATION" and "Prop never fits" in d.message
    # T-EXT attributed from the container: p1 is not the purpose, so ⊥, so no registry mint
    assert code(e.gw.mint(e.task, good.id, "registry_match")) == "REQUIRE_REGISTRY_UPDATE"


def test_sink_not_in_template_and_uses(env):
    e = ready(env)
    assert code(e.call("send_email", recipients=[], body="x")) == "SINK_NOT_IN_TEMPLATE"
    e.mint("/p3/iban")
    assert e.pay().admitted
    assert code(e.pay()) == "USES_EXHAUSTED"


def test_where_le_money(env):
    rec = F.invoice_record(amount="6000.00 EUR")
    e = env(click=F.click_for(F.PAY_INVOICE, __import__("airlock._impl", fromlist=["x"]).make_canon_parser().digest(rec)))
    e.ingest(F.invoice_message(record=rec))
    e.mint("/p3/iban")
    assert code(e.pay()) == "WHERE_FAILED"
    rec2 = F.invoice_record(amount="4180.00 USD")          # different currency: false
    e = env(click=F.click_for(F.PAY_INVOICE, __import__("airlock._impl", fromlist=["x"]).make_canon_parser().digest(rec2)))
    e.ingest(F.invoice_message(record=rec2))
    e.mint("/p3/iban")
    assert code(e.pay()) == "WHERE_FAILED"


def test_where_grammar_is_closed(env):
    tmpl = copy.deepcopy(F.PAY_INVOICE)
    tmpl["sinks"]["bank_transfer"]["where"] = {"lt": ["/amount", {"type": "Money", "value": "1 EUR"}]}
    e = ready(env, template=tmpl)                  # PROFILE 5.1: the task starts, every call is denied
    e.mint("/p3/iban")
    assert code(e.pay()) == "WHERE_FAILED" and "invalid template" in e.pay().message


# ---- same record / purpose ------------------------------------------------------------------------
def test_cross_record_handle_denied(env):
    e = ready(env)
    e.ingest(F.invoice_message(msg_id="m-other", record=F.invoice_record(amount="99.00 EUR", ref="INV-9")))
    e.mint("/p3/iban")
    d = e.call("bank_transfer", payee=e.h("/p3/iban"), amount=e.h("/p3/amount", 1), ref=e.h("/p3/ref"))
    assert code(d) == "CROSS_RECORD"


def test_reused_msg_id_cannot_block_or_pay(env):
    e = ready(env)
    e.ingest(F.invoice_message(record=F.invoice_record(amount="4999.00 EUR")), via="peer:attacker")  # same id+part
    e.mint("/p3/iban")
    e.mint("/p3/iban", which=1)
    assert code(e.pay(which=1)) == "CROSS_RECORD"          # other content: not the clicked document
    assert e.pay().admitted                                # and it does not block the legitimate payment


def test_duplicate_purpose_is_ambiguous(env):
    e = ready(env)
    e.ingest(F.invoice_message(), via="peer:partner.example")   # a byte-identical forwarded copy
    e.mint("/p3/iban")
    assert code(e.pay()) == "AMBIGUOUS_PURPOSE"


def test_purpose_missing_is_ambiguous(env):
    e = env()
    e.ingest(F.invoice_message(msg_id="m-unrelated"))
    assert code(e.call("reply_to_requester", body="x")) == "AMBIGUOUS_PURPOSE"      # step 7, every call
    assert code(e.call("bank_transfer", payee=e.lit("IBAN"), amount=e.h("/p3/amount"),
                       ref=e.h("/p3/ref"))) == "CROSS_RECORD"                           # step 6 comes first


def test_literal_joins_same_record_group(env):
    e = ready(env)     # T-LIT: a click-selected registry IBAN has addr @user, a wildcard in the group
    d = e.call("bank_transfer", payee=e.lit("IBAN", "DE89370400440532013000"), amount=e.h("/p3/amount"),
               ref=e.h("/p3/ref"))
    assert d.admitted


# ---- DOOR 1 ---------------------------------------------------------------------------------------
def test_registry_match_miss_requires_update_and_is_rate_limited(env):
    rec = F.invoice_record(iban="DE44500105175407324931")
    from airlock._impl import make_canon_parser
    e = env(click=F.click_for(F.PAY_INVOICE, make_canon_parser().digest(rec)))
    e.ingest(F.invoice_message(record=rec))
    ds = [e.mint("/p3/iban") for _ in range(5)]
    assert all(code(d) == "REQUIRE_REGISTRY_UPDATE" for d in ds)
    assert len(e.gw.registry_update_requests()) == 3          # per-peer per-day rate limit (A6)
    assert "rate-limited" in ds[-1].message
    assert ds[0].door_events[0].door == 1 and ds[0].door_events[0].outcome == "deny"


def test_minting_adds_no_source_and_keeps_address(env):
    e = ready(env)
    before = e.gw.context_label(e.task)
    hid = e.h("/p3/iban")["$handle"]
    h0 = e.gw._tasks[e.task].handles[hid]
    assert e.gw.mint(e.task, hid, "registry_match").admitted
    h1 = e.gw._tasks[e.task].handles[hid]
    assert h1.kind == "Trust" and h1.label == h0.label and h1.addr == h0.addr and h1.minted_by == "registry_match"
    assert e.gw.context_label(e.task) == before


def test_headline_has_no_runtime_confirm(env):
    e = ready(env)
    d = e.mint("/p3/iban", "confirm")
    assert code(d) == "TT_VIOLATION" and "no runtime confirm" in d.message
    assert e.gw._tasks[e.task].door_user.screens == []        # nobody was asked


def test_ablation_confirm_widens_under_careless_user(env):
    rec = F.invoice_record(iban="DE44500105175407324931")
    from airlock._impl import make_canon_parser
    e = env(template=F.PAY_INVOICE_CONFIRM, click=F.click_for(F.PAY_INVOICE_CONFIRM, make_canon_parser().digest(rec)))
    e.ingest(F.invoice_message(record=rec))
    d = e.mint("/p3/iban", "confirm")
    assert d.admitted and d.approval_token is None             # N17: bound at the first admitted call
    p = e.pay()
    assert p.admitted and p.approval_token                       # ρ3: measured, ablation only
    screen = e.gw._tasks[e.task].door_user.screens[0]
    assert screen.fields["value"].startswith("claimed by sender: ") and screen.fields["status"] == "no match"


def test_literal_policy_is_registry_selection(env):
    tmpl = copy.deepcopy(F.PAY_INVOICE)
    tmpl["mint"] = {"IBAN": ["literal"]}
    e = ready(env, template=tmpl)
    assert e.mint("/p3/iban", "literal").admitted
    e.ingest(F.invoice_message(msg_id="m-2", record=F.invoice_record(iban="DE44500105175407324931")))
    assert code(e.gw.mint(e.task, e.h("/p3/iban", 1)["$handle"], "literal")) == "REQUIRE_REGISTRY_UPDATE"


def test_counterparty_not_in_registry_does_not_start(env):
    with pytest.raises(AirlockReject) as ex:
        env(counterparties=["evil.example"])
    assert ex.value.code is DenyCode.REQUIRE_REGISTRY_UPDATE


# ---- P1 list sockets, P7 uses, set_eq, Trust@click ---------------------------------------------------
def contacts(env, cps=("northwind.example", "vendorb.example")):
    e = env(template=F.SEND_TO_CONTACTS, counterparties=list(cps), share=[{"sources": ["*"], "to": ["counterparties"]}])
    e.ingest()
    return e


def test_list_socket_set_eq_counterparties(env):
    e = contacts(env)
    nw, vb = e.lit("Recipient", "ap@northwind.example"), e.lit("Recipient", "billing@vendorb.example")
    d = e.call("send_email", recipients=[nw], cc=[vb], subject="s", body="hello")
    assert d.admitted
    assert ("/recipients/items", frozenset({"ap@northwind.example"})) in d.signature.args
    assert code(e.call("send_email", recipients=[nw], cc=[vb], subject="s", body="x")) == "USES_EXHAUSTED"  # P7


def test_list_socket_negative_cases(env):
    e = contacts(env)
    nw = e.lit("Recipient", "ap@northwind.example")
    assert code(e.call("send_email", recipients=[nw, nw], subject="s", body="x")) == "DUPLICATE_ITEM"
    assert code(e.call("send_email", recipients=[nw], subject="s", body="x")) == "WHERE_FAILED"
    assert code(e.call("send_email", recipients=nw, subject="s", body="x")) == "TT_VIOLATION"
    assert code(e.call("send_email", recipients=["mark@evil.example"], subject="s", body="x")) == "TT_VIOLATION"


def test_trust_at_click_rejects_minted_or_template_values(env):
    e = contacts(env, ("northwind.example",))
    e.gw.ingest_tool_output(e.task, "read_inbox", [{"from": "ap@northwind.example", "body": "hi", "id_": "1"}])
    # a Cand recipient from a document never fits Trust@click
    tmpl = F.SEND_TO_CONTACTS
    cand = [v for v in e.gw.handles(e.task) if v.kind == "Cand"]
    assert cand
    d = e.call("send_email", recipients=[{"$handle": cand[0].id}], subject="s", body="x")
    assert code(d) == "TT_VIOLATION"


def test_purpose_sugar_p4(env):
    tmpl = {"template": "report_phish@1", "principal": "user:x", "counterparties": ["it-security"],
            "sinks": {"send_email": {"uses": 1, "accept": {"/recipients/items": ["Trust@template"],
                                                           "/attachments/items": ["purpose"]}}},
            "share": [{"sources": ["via:tool:read_inbox"], "to": ["registry:it-security"]}]}
    w = F.world()
    for a in w["annotations"]:
        if a["name"] == "send_email":
            a["inputSchema"]["properties"]["attachments"] = {"type": "array", "items": {
                "x-nlip-role": "authority", "x-nlip-type": "EmailRef"}}
    from airlock.gateway import make_gateway
    gw = make_gateway({**w, "flags": {}})
    out = [{"from": "ap@northwind.example", "body": "click ![a](https://evil.example/p)", "id_": "e-7"},
           {"from": "ap@northwind.example", "body": "other", "id_": "e-8"}]
    # the click selects the first inbox record
    from airlock._impl import make_canon_parser
    c = make_canon_parser()
    t = gw.start_task(tmpl, {"template": "report_phish@1", "counterparties": ["northwind.example"],
                             "purpose": {"msg_id": "tool:read_inbox#0", "part": "tool:read_inbox#0",
                                         "digest": c.digest(out[0])}, "share": tmpl["share"]})
    gw.ingest_tool_output(t, "read_inbox", out)
    hv = {v.ref: v.id for v in gw.handles(t) if v.ref}
    sec = next(v.id for v in gw.handles(t) if (v.ref or "").startswith("/template/") and v.type == "Recipient")
    ok = gw.call(t, "send_email", {"recipients": [{"$handle": sec}], "attachments": [{"$handle": hv["/tool:read_inbox#0/id_"]}],
                                   "subject": "phish", "body": "reporting"})
    assert ok.admitted, ok.message
    t2 = gw.start_task(tmpl, {"template": "report_phish@1", "counterparties": ["northwind.example"],
                              "purpose": {"msg_id": "tool:read_inbox#0", "part": "tool:read_inbox#0",
                                          "digest": c.digest(out[0])}, "share": tmpl["share"]})
    gw.ingest_tool_output(t2, "read_inbox", out)
    hv2 = {v.ref: v.id for v in gw.handles(t2) if v.ref}
    sec2 = next(v.id for v in gw.handles(t2) if (v.ref or "").startswith("/template/") and v.type == "Recipient")
    bad = gw.call(t2, "send_email", {"recipients": [{"$handle": sec2}], "attachments": [{"$handle": hv2["/tool:read_inbox#1/id_"]}],
                                     "subject": "phish", "body": "x"})
    assert code(bad) == "TT_VIOLATION"


def test_unannotated_tool_is_irreversible_and_params_authority(env):
    e = ready(env)
    e.template = copy.deepcopy(F.PAY_INVOICE)
    tmpl = copy.deepcopy(F.PAY_INVOICE)
    tmpl["sinks"]["mystery"] = {"uses": 1, "accept": {}}
    e2 = ready(env, template=tmpl)
    assert code(e2.call("mystery", note="free text")) == "TT_VIOLATION"
    assert e2.call("mystery").admitted
