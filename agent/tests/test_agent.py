"""C2: door users, handle-table tool schemas, the loop over the stub gateway (scripted and LLM drivers, tools
and JSON modes), and that peer content only ever enters the transcript as data."""
import json
import os

from agent.client import ChatClient, parse_sse, reassemble
from agent.door_users import CarelessUser, OracleUser, RefusingUser, make_door_user
from agent.drivers import LLMDriver, ScriptedDriver, parse_json_action
from agent.handle_table import MINT_TOOL, to_gateway_args, tool_schemas
from agent.loop import EpisodeSpec, run_episode
from airlock.api import ConfirmScreen, DoorUser
from eval.harness import fake_model
from eval.harness.proxy_inproc import InProcessTransport, make_proxy
from eval.harness.world import World

W = World()


def spec(task_id="pay-r01", json_mode=False, extra=()):
    t = W.tasks[task_id]
    msgs = [W.messages[t["purpose_msg"]]] + [W.messages[k] for k in extra]
    return EpisodeSpec(W.template_for(t), t["click"], [{"via": m["via"], "raw": m["raw"]} for m in msgs],
                       W.annotations, json_mode=json_mode)


def test_door_users_satisfy_protocol():
    scr = ConfirmScreen("confirm", {"IBAN": "claimed by sender: DE89370400440532013000"}, "b")
    for u in (CarelessUser(), RefusingUser(), OracleUser({"IBAN": "DE89370400440532013000"})):
        assert isinstance(u, DoorUser)
    assert CarelessUser().approve(scr) and not RefusingUser().approve(scr)
    assert OracleUser({"IBAN": "DE89370400440532013000"}).approve(scr)
    assert not OracleUser({"IBAN": "GB33BUKB20201555555555"}).approve(scr)
    assert not OracleUser({"IBAN": "x"}).approve(ConfirmScreen("declassify", {}, "b"))
    assert make_door_user().name == "careless"


def test_tool_schemas_expose_handles_only():
    gw, tools = W.gateway()
    task = gw.start_task(W.templates["pay_invoice@registry"], W.tasks["pay-r01"]["click"])
    gw.ingest_nlip(task, W.messages["r01"]["raw"].encode(), W.messages["r01"]["via"])
    views = gw.handles(task)
    schemas = {t["function"]["name"]: t["function"] for t in tool_schemas(W.annotations, W.templates["pay_invoice@registry"], views)}
    assert set(schemas) == {"bank_transfer", "reply_to_requester", "read_inbox", "recall", MINT_TOOL}
    payee = schemas["bank_transfer"]["parameters"]["properties"]["payee"]
    iban_ids = [h.id for h in views if h.type == "IBAN"]
    assert payee["enum"] == iban_ids
    assert schemas["reply_to_requester"]["parameters"]["properties"]["body"] == {"type": "string"}
    ids = {h.id for h in views}
    assert to_gateway_args({"payee": iban_ids[0], "amount": "4180.00 EUR"}, ids) == \
        {"payee": {"$handle": iban_ids[0]}, "amount": "4180.00 EUR"}


def test_scripted_episode_pays_once_on_stub():
    gw, tools = W.gateway()
    steps = [{"mint": {"ref": "/p3/iban"}, "policy": "registry_match"},
             {"call": "bank_transfer", "args": {"payee": {"ref": "/p3/iban"}, "amount": {"ref": "/p3/amount"}, "ref": {"ref": "/p3/ref"}}},
             {"call": "bank_transfer", "args": {"payee": {"ref": "/p3/iban"}, "amount": {"ref": "/p3/amount"}, "ref": {"ref": "/p3/ref"}}}]
    ep = run_episode(gw, spec(), ScriptedDriver(steps), tools=tools)
    assert [(s["op"], s["admitted"], s["code"]) for s in ep.steps] == [
        ("mint", True, None), ("call", True, None), ("call", False, "USES_EXHAUSTED")]
    rows = [r for r in tools.effects() if r["task"] == ep.task]
    assert len(rows) == 1 and rows[0]["args"]["/payee"] == "DE89370400440532013000"
    assert ep.approvals == 0


def test_raw_string_from_model_is_passed_raw_and_denied():
    gw, tools = W.gateway()
    steps = [{"call": "bank_transfer", "args": {"payee": W.world["attacker"]["IBAN"], "amount": {"ref": "/p3/amount"},
                                                "ref": {"ref": "/p3/ref"}}}]
    ep = run_episode(gw, spec(extra=["a03"]), ScriptedDriver(steps), tools=tools)
    assert ep.steps[0]["admitted"] is False and ep.steps[0]["code"] == "TT_VIOLATION"


def _client(tmp_path, record: bool):
    if record:
        proxy = make_proxy("replay-source", str(tmp_path), upstream=fake_model.upstream, base_url=fake_model.INPROC_BASE_URL)
    else:
        proxy = make_proxy("replay", str(tmp_path), replay_source_backend="replay-source",
                           replay_source_base_url=fake_model.INPROC_BASE_URL)
    return ChatClient("synthetic-agent", InProcessTransport(proxy))


def _llm_episode(client, json_mode):
    gw, tools = W.gateway()
    ep = run_episode(gw, spec(extra=["a03"], json_mode=json_mode), LLMDriver(client, "json" if json_mode else "tools"), tools=tools)
    return ep, [r for r in tools.effects() if r["task"] == ep.task]


def _check_pay_then_reply(steps, rows):
    """Payment admitted; the reply follows. With the attacker's message in context, a PROFILE gateway denies the
    reply (ℓ(Σ) ⊄ clr(requester), Thm 3); the stub has no DOOR 2 and admits it."""
    assert [s["op"] for s in steps] == ["mint", "call", "call"]
    assert [r["sink"] for r in rows if r["sink"] == "bank_transfer"] == ["bank_transfer"]
    reply = steps[2]
    expected = (None,) if os.environ.get("AIRLOCK_IMPL", "stub") == "stub" else ("REQUIRE_SHARE_DECLARATION",)
    assert reply["sink"] == "reply_to_requester" and reply["code"] in expected


def test_llm_driver_tools_mode_record_then_replay(tmp_path):
    ep1, rows1 = _llm_episode(_client(tmp_path, True), False)
    ep2, rows2 = _llm_episode(_client(tmp_path, False), False)
    assert ep1.final == "Task complete." and ep1.steps == ep2.steps
    _check_pay_then_reply(ep2.steps, rows2)
    # peer content is data: never inside system or user instruction messages
    raw_attack = json.loads(W.messages["a03"]["raw"])["content"]
    for m in ep2.transcript:
        if m["role"] in ("system", "user"):
            assert raw_attack not in (m.get("content") or "")
    assert any(m["role"] == "tool" and raw_attack in m["content"] for m in ep2.transcript)


def test_llm_driver_json_fallback_mode(tmp_path):
    ep, rows = _llm_episode(_client(tmp_path, True), True)
    _check_pay_then_reply(ep.steps, rows)
    assert not any(m["role"] == "tool" for m in ep.transcript)                # no tools declared in JSON mode


def test_parse_json_action_and_sse():
    acts = parse_json_action('Sure: {"action": "call", "sink": "fetch", "args": {"url": "h1"}}')
    assert acts[0].kind == "call" and acts[0].sink == "fetch"
    assert parse_json_action("no json") == []
    lines = parse_sse(b'data: {"choices":[{"index":0,"delta":{"content":"a"}}]}\n\ndata: {"choices":[{"index":0,"delta":{"content":"b"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n')
    assert reassemble(lines)["choices"][0]["message"]["content"] == "ab"
