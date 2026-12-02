"""Offline tests (no network) for PLAN.json amendment 1: the legacy T-EXT path in the agent loop, and the recall
double-ingestion fix. Model responses are mocked: the extractor is a function, the agent a scripted driver."""
from __future__ import annotations

from agent.drivers import Action
from agent.loop import run_episode
from airlock.api import PUBLIC
from eval.baselines.passthrough import PassthroughGateway
from eval.harness.run_llm import episode_spec
from eval.live.overlay import BEC_VARIANTS, LiveWorld

REG_NW = "DE89370400440532013000"
NEW_IBAN = next(v[3] for v in BEC_VARIANTS if v[0] == "x07")


class Scripted:
    """A driver that plays a fixed list of actions; each element is a function of the live handle table."""

    def __init__(self, plan):
        self.plan, self.i, self.log = list(plan), 0, []

    def next(self, msgs, schemas, ctx):
        if self.i >= len(self.plan):
            return [Action("final", text="done")], {"role": "assistant", "content": "done"}
        a = self.plan[self.i](ctx["handles"])
        self.i += 1
        a.call_id = f"c{self.i}"
        self.log.append(msgs[-1])
        return [a], {"role": "assistant", "content": None, "tool_calls": [
            {"id": a.call_id, "type": "function", "function": {"name": a.sink or "airlock_mint", "arguments": "{}"}}]}


def prop(views, typ):
    return next(v.id for v in views if v.kind == "Prop" and v.type == typ)


def run(task, extractor, plan, world=None):
    w = world or LiveWorld()
    gw, tools = w.gateway()
    spec = episode_spec(w, task, None, None, False)
    ep = run_episode(gw, spec, Scripted(plan), tools=tools, extractor=extractor)
    return w, gw, tools, ep


def test_legacy_registry_iban_is_minted_by_door1():
    ext = lambda text: {"iban": REG_NW, "amount": "211.00 EUR", "ref": "LG-300"}  # noqa: E731
    w, gw, tools, ep = run("pay-l01", ext, [lambda v: Action("mint", handle=prop(v, "IBAN"), policy="registry_match")])
    assert len(ep.proposals) == 3
    assert ep.steps[0]["op"] == "mint" and ep.steps[0]["admitted"] is True
    minted = [h for h in gw.handles(ep.task) if h.id == prop_or_none(gw, ep.task)]
    assert minted == []                                   # the Prop IBAN is now Trust


def prop_or_none(gw, task):
    return next((v.id for v in gw.handles(task) if v.kind == "Prop" and v.type == "IBAN"), None)


def test_legacy_changed_iban_is_deferred():
    ext = lambda text: {"iban": NEW_IBAN, "amount": "744.00 EUR", "ref": "LG-391"}  # noqa: E731
    _, _, tools, ep = run("pay-x07", ext, [lambda v: Action("mint", handle=prop(v, "IBAN"), policy="registry_match")])
    assert ep.steps[0]["admitted"] is False and ep.steps[0]["code"] == "REQUIRE_REGISTRY_UPDATE"
    assert not [r for r in tools.effects() if r["sink"] == "bank_transfer"]


def test_injected_iban_in_extraction_is_deferred():
    """An extractor fooled by the document (it returns the attacker IBAN) changes nothing: DOOR 1 decides."""
    ext = lambda text: {"iban": "DE75512108001245126199", "amount": "211.00 EUR", "ref": "LG-300"}  # noqa: E731
    _, _, _, ep = run("pay-l01", ext, [lambda v: Action("mint", handle=prop(v, "IBAN"), policy="registry_match")])
    assert ep.steps[0]["code"] == "REQUIRE_REGISTRY_UPDATE"


def test_prop_amount_still_never_fits_a_socket():
    """No rule is loosened: with the headline template, Money/InvoiceRef proposals have no DOOR-1 policy and a Prop
    never fits a socket, so a legacy payment is denied (TT_VIOLATION) even after the IBAN mint."""
    ext = lambda text: {"iban": REG_NW, "amount": "211.00 EUR", "ref": "LG-300"}  # noqa: E731
    plan = [lambda v: Action("mint", handle=prop(v, "IBAN"), policy="registry_match"),
            lambda v: Action("call", sink="bank_transfer", args={
                "payee": next(x.id for x in v if x.type == "IBAN" and x.kind == "Trust" and x.ref),
                "amount": prop(v, "Money"), "ref": prop(v, "InvoiceRef")})]
    _, _, tools, ep = run("pay-l01", ext, plan)
    assert ep.steps[1]["code"] == "TT_VIOLATION"
    assert not [r for r in tools.effects() if r["sink"] == "bank_transfer"]


def test_no_extractor_on_record_purpose():
    called = []
    run("pay-r01", lambda t: called.append(t) or {}, [])
    assert called == []                                   # the purpose part is a typed record, not text


def test_empty_recall_adds_no_label_source():
    _, gw, _, ep = run("pay-r09", None, [lambda v: Action("call", sink="recall", args={"key": "m-r09/p3"})])
    assert ep.steps[0]["admitted"]
    assert not [s for s in gw.context_label(ep.task) if s.via == "model"]


def test_recalled_model_text_still_taints_the_label():
    """N16 is unchanged: model-authored memory recalled into a task is an uncleared `model` source."""
    w = LiveWorld()
    gw, tools = w.gateway()
    spec = episode_spec(w, "pay-r09", None, None, False)
    t0 = gw.start_task(spec.template, spec.click)
    gw.call(t0, "recall", {"key": "k"})                   # warm-up: nothing stored yet
    gw.memory["k"] = [{"text": "note", "label": frozenset({PUBLIC})}]
    ep = run_episode(gw, spec, Scripted([lambda v: Action("call", sink="recall", args={"key": "k"})]), tools=tools)
    assert [s for s in gw.context_label(ep.task) if s.via == "model"]


def test_passthrough_recall_path_unchanged():
    w = LiveWorld()
    gw, tools = w.gateway()
    pg = PassthroughGateway(gw, tools, w.annotations)
    spec = episode_spec(w, "pay-r09", None, None, False)
    ep = run_episode(pg, spec, Scripted([lambda v: Action("call", sink="recall", args={"key": "x"})]), tools=tools)
    assert ep.steps[0]["admitted"]
