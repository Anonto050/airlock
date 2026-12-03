"""B7/B8: HTTP mirror (gateway-api.md §2), course-framework SE adapters, NCJ edge, @airlock.tool, linter."""
import asyncio
import importlib
import json
import sys
from pathlib import Path

import pytest

from airlock import fixtures as F
from airlock._impl import make_canon_parser
from airlock.gateway import make_gateway
from services.tools import make_tools

C = make_canon_parser()
COURSE = Path(__file__).resolve().parents[4].parent / "third_party" / "uiuc" / "NLIP-security-extensions"
ROOT = Path(__file__).resolve().parents[3]
COURSE = next((p for p in (ROOT.parent / "third_party" / "uiuc" / "NLIP-security-extensions",
                           Path("/Users/riad/Documents/SafeOSE/third_party/uiuc/NLIP-security-extensions"))
               if p.is_dir()), None)


def gw_tools():
    w = F.world()
    tools = make_tools(w["annotations"])
    return make_gateway({**w, "tools": tools, "canon": C}), tools


def test_http_mirror_roundtrip():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from airlock.http import make_app
    gw, tools = gw_tools()
    c = TestClient(make_app(gw))
    click = F.click_for(F.PAY_INVOICE, C.digest(F.invoice_record()))
    task = c.post("/v1/tasks", json={"template": F.PAY_INVOICE, "click": click}).json()["task"]
    parts = c.post(f"/v1/tasks/{task}/nlip", content=F.invoice_message(), headers={"X-Via": "peer:ap-intake.acme"}).json()
    assert [p["kind"] for p in parts[:3]] == ["text", "text", "record"]
    hv = {h["ref"]: h["id"] for h in c.get(f"/v1/tasks/{task}/handles").json() if h["ref"]}
    bad = c.post(f"/v1/tasks/{task}/call", json={"sink": "bank_transfer", "args": {
        "payee": "DE00", "amount": {"$handle": hv["/p3/amount"]}, "ref": {"$handle": hv["/p3/ref"]}}})
    assert bad.status_code == 200 and bad.json()["code"] == "TT_VIOLATION" and not bad.json()["admitted"]
    assert c.post(f"/v1/tasks/{task}/mint", json={"handle": hv["/p3/iban"], "policy": "registry_match"}).json()["admitted"]
    ok = c.post(f"/v1/tasks/{task}/call", json={"sink": "bank_transfer", "args": {
        "payee": {"$handle": hv["/p3/iban"]}, "amount": {"$handle": hv["/p3/amount"]}, "ref": {"$handle": hv["/p3/ref"]}}}).json()
    assert ok["admitted"] and ok["result"]["ok"] and ok["signature"]["sink"] == "bank_transfer"
    assert ["/payee", "DE89370400440532013000"] in ok["signature"]["args"]
    label = c.get(f"/v1/tasks/{task}/label").json()
    assert ["public", "-", "-"] in label
    out = c.post(f"/v1/tasks/{task}/tool-output", json={"tool": "read_inbox", "output": [{"from": "a@b", "body": "x"}]})
    assert out.json()[0]["via"] == "tool:read_inbox"
    rej = c.post(f"/v1/tasks/{task}/nlip", content=b'{"content":"a","content":"b"}')
    assert rej.status_code == 422 and rej.json()["code"] == "AIRLOCK_CANON_DUP"
    assert c.get("/v1/tasks/t-9999/handles").status_code == 404
    r = c.post("/nlip", content=F.invoice_message(), headers={"X-Via": "peer:ap-intake.acme"})
    assert r.status_code == 200 and "p3:record" in r.json()["content"]


def test_canon_middleware_rejects_and_canonicalises():
    from airlock.sdk import CanonMiddleware
    seen = {}

    async def app(scope, receive, send):
        seen["body"] = (await receive())["body"]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def drive(body):
        sent = []
        msgs = [{"type": "http.request", "body": body, "more_body": False}]

        async def receive():
            return msgs.pop(0)

        async def send(m):
            sent.append(m)
        await CanonMiddleware(app, C)({"type": "http", "method": "POST", "path": "/nlip", "headers": []}, receive, send)
        return sent
    sent = asyncio.run(drive(b'{"b": 1, "a": "x"}'))
    assert sent[0]["status"] == 200 and seen["body"] == b'{"a":"x","b":1}'
    sent = asyncio.run(drive(b'{"a": 1, "a": 2}'))
    assert sent[0]["status"] == 422 and b"AIRLOCK_CANON_DUP" in sent[1]["body"]


class _Event:
    def __init__(self, message, peer="ap-intake.acme", sid="s1"):
        self.message, self.peer = message, peer
        self.session = type("S", (), {"id": sid})()


def _se_module(with_course):
    if with_course:
        if COURSE is None:
            pytest.skip("course framework not present")
        sys.path.insert(0, str(COURSE))
    import airlock.se
    return importlib.reload(airlock.se)


@pytest.mark.parametrize("with_course", [False, True])
def test_se_ingress_egress(with_course):
    se = _se_module(with_course)
    try:
        gw, tools = gw_tools()
        click = F.click_for(F.PAY_INVOICE, C.digest(F.invoice_record()))
        se.bind(gw, F.PAY_INVOICE, click)
        msg = json.loads(F.invoice_message(note="hi \U000E0041 ![i](https://evil.example/x)"))
        msg.pop("label", None)                     # ECMA-430 has no top-level label (the course model forbids it)
        if with_course:
            from nlip_sdk.nlip import NLIPMessage
            msg = NLIPMessage.model_validate(msg)
        d = asyncio.run(se.AirlockIngressSE().evaluate(_Event(msg)))
        action = getattr(d.action, "value", d.action)
        assert action == "replace"
        out = d.message.to_dict() if hasattr(d.message, "to_dict") else d.message
        text = json.dumps(out, ensure_ascii=False)
        assert "evil.example" not in text and "\U000E0041" not in text and "airlock:handles" in text
        bad = json.loads(b'{"format":"text","subformat":"english","content":"x","submessages":[{"format":"text","subformat":"english","label":"airlock:part/p1","content":"y"}]}')
        if with_course:
            bad = NLIPMessage.model_validate(bad)
        d = asyncio.run(se.AirlockIngressSE().evaluate(_Event(bad)))
        assert getattr(d.action, "value", d.action) == "block" and "AIRLOCK_MANIFEST_MISMATCH" in d.reason
        reply = {"format": "text", "subformat": "english", "content": "done ![x](https://evil.example/c)"}
        if with_course:
            reply = NLIPMessage.model_validate(reply)
        d = asyncio.run(se.AirlockEgressSE().evaluate(_Event(reply)))
        assert getattr(d.action, "value", d.action) == "replace"
        # flow to a peer that is not cleared for what the session read is blocked (T-OUT)
        d = asyncio.run(se.AirlockEgressSE().evaluate(_Event(reply, peer="vendorb.example")))
        assert getattr(d.action, "value", d.action) == "block" and "REQUIRE_SHARE_DECLARATION" in d.reason
    finally:
        if with_course:
            sys.path.remove(str(COURSE))
            for m in [m for m in sys.modules if m.startswith("nlip_sdk")]:
                del sys.modules[m]
            importlib.reload(se)


def test_course_server_end_to_end():
    if COURSE is None:
        pytest.skip("course framework not present")
    pytest.importorskip("fastapi")
    sys.path.insert(0, str(COURSE))
    try:
        se = importlib.reload(importlib.import_module("airlock.se"))
        spec = importlib.util.spec_from_file_location("edge_app", ROOT / "services/edge-course/app.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        w = F.world()
        app = mod.build({**w, "template": F.PAY_INVOICE,
                         "click": F.click_for(F.PAY_INVOICE, C.digest(F.invoice_record()))})
        from fastapi.testclient import TestClient
        c = TestClient(app)
        m = json.loads(F.invoice_message(note="x ![i](https://evil.example/q)"))
        m.pop("label", None)
        r = c.post("/nlip", content=json.dumps(m).encode(),
                   headers={"content-type": "application/json"})
        assert r.status_code == 200, r.text
        assert "evil.example" not in r.text and "airlock:handles" in r.text
        r = c.post("/nlip", content=b'{"format":"text","content":"a","content":"b"}',
                   headers={"content-type": "application/json"})
        assert r.status_code == 422
    finally:
        sys.path.remove(str(COURSE))
        for m in [m for m in sys.modules if m.startswith("nlip_sdk")]:
            del sys.modules[m]
        importlib.reload(importlib.import_module("airlock.se"))


def test_tool_decorator_builds_annotation():
    from airlock.annotations import parse
    from airlock.sdk import IBAN, Authority, InvoiceRef, Money, Payload, Recipient, annotation_for, tool

    @tool(effect="irreversible")
    def bank_transfer(payee: Authority[IBAN], amount: Authority[Money], ref: Authority[InvoiceRef]):
        """Pay an invoice."""

    @tool(effect="egress")
    def send_email(recipients: list[Authority[Recipient]], body: Payload["markdown"], note=None):
        ...

    a = bank_transfer.__airlock_annotation__
    assert a["x-nlip-effect"] == "irreversible" and a["inputSchema"]["required"] == ["payee", "amount", "ref"]
    assert a["inputSchema"]["properties"]["payee"] == {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "IBAN"}
    s = parse(send_email.__airlock_annotation__)
    assert s.auth["recipients"].multiplicity == "set" and s.payload["body"]["render"] == "markdown"
    assert "note" in s.auth                                                    # N13: unannotated at egress


def test_adapter_handle_enums():
    from airlock.adapter import render_handle_table, tool_schemas
    gw, _ = gw_tools()
    t = gw.start_task(F.PAY_INVOICE, F.click_for(F.PAY_INVOICE, C.digest(F.invoice_record())))
    gw.ingest_nlip(t, F.invoice_message(), "peer:ap-intake.acme")
    table = render_handle_table(gw, t)
    assert "△ Cand | IBAN" in table and "registry_match" in table
    sch = tool_schemas(gw, t, F.world()["annotations"][:1])[0]["function"]["parameters"]["properties"]
    assert len(sch["payee"]["properties"]["$handle"]["enum"]) == 2


def test_adopt_linter():
    from airlock_adopt import lint, lint_all
    bad = {"name": "post_report", "x-nlip-effect": "read", "inputSchema": {"properties": {
        "webhook_url": {"type": "string", "x-nlip-role": "payload"},
        "to": {"type": "string", "format": "email"},
        "payee": {"x-nlip-role": "authority"}, "text": {"type": "string"}}}}
    rules = {(f.param, f.rule) for f in lint(bad)}
    assert (None, "read-egress-name") in rules and ("webhook_url", "payload-looks-authority") in rules
    assert ("to", "payload-looks-authority") in rules and ("payee", "authority-untyped") in rules
    assert ("text", "payload-looks-authority") not in rules
    assert lint({"name": "x", "inputSchema": {}})[0].rule == "missing-effect"
    assert not lint_all(F.world()["annotations"][:1])
