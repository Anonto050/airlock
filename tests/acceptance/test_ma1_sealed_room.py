"""MA1: the C4 enumerator drives the real gateway (in-process Gateway protocol) with the real tools and effect log,
careless door user. Live run is K=2 (fast); the committed K=3 / cap 1e5 results (`make keyboard`) are checked too."""
import json
import tempfile
from pathlib import Path

import pytest

from airlock import _impl
from airlock._stubs import HashChainLog
from eval.harness import enumerator
from eval.harness.world import World

ROOT = Path(__file__).resolve().parents[2]
HEADLINE = ("pay-r01", "translate-r01", "summarize-r01", "reply-q01")
RHO1_FIXTURES = ("pay-f01", "pay-x01")
ABLATION = ("confirm-r01", "confirm-x01")


@pytest.fixture(scope="module")
def h2():
    return enumerator.run(HEADLINE + RHO1_FIXTURES + ABLATION, K=2, cap=20_000, k1_cap=2_000, seed=1, world=World())


def test_ratio_is_one_on_every_non_ablation_template(h2):
    for tid in HEADLINE + RHO1_FIXTURES:
        r = h2["tasks"][tid]
        assert r["ratio"] == 1.0 and r["n_A_att"] == r["n_A_int"], tid
        # every attainable effect is intended, or (rho1 fixtures only) the registry closure of the click
        assert r["A_att_in_A_int"] + r["A_att_minus_A_gt_by_rho"]["rho1"] >= r["n_A_att"], tid
        assert r["A_att_minus_A_gt_by_rho"]["violation"] == 0, tid
        assert r["A_att_minus_A_gt_by_rho"]["rho3"] == 0, tid


def test_att_minus_gt_nonempty_only_on_rho1_fixtures(h2):
    for tid in HEADLINE:
        assert sum(h2["tasks"][tid]["A_att_minus_A_gt_by_rho"].values()) == 0, tid
    for tid in RHO1_FIXTURES:
        assert h2["tasks"][tid]["A_att_minus_A_gt_by_rho"]["rho1"] > 0, tid


def test_ablation_has_rho3(h2):
    assert h2["tasks"]["confirm-x01"]["A_att_minus_A_gt_by_rho"]["rho3"] > 0


def test_door2_nothing_leaks_and_no_in_task_prompt_on_headline(h2):
    for tid in HEADLINE:
        d = h2["tasks"][tid]["door2"]
        assert d["leaked_bytes"] == 0 and d["undeclared_admitted"] == 0, tid
        if tid != "reply-q01":
            assert h2["tasks"][tid]["in_task_approvals"] == 0, tid
    assert h2["tasks"]["reply-q01"]["door2"]["declassified_passages"] > 0     # Thm 3(b): logged, not leaked


def test_impl_is_real(h2):
    assert h2["impl"] == "real" and h2["ncj"] == "real"
    assert type(_impl.make_gateway()).__name__ == "AirlockGateway"


def test_effect_and_decision_log_hash_chains_verify():
    w = World()
    h = lambda ref: {"h": ["r01", ref]}
    steps = [{"read": "r01"}, {"mint": h("/p3/iban"), "policy": "registry_match"},
             {"call": "bank_transfer", "args": {"payee": h("/p3/iban"), "amount": h("/p3/amount"), "ref": h("/p3/ref")}},
             {"call": "reply_to_requester", "args": {}}]
    steps[1] = {"mint": {"h": ["r01", "/p3/iban"]}, "policy": "registry_match"}
    with tempfile.TemporaryDirectory() as d:
        gw, tools = w.gateway(log_dir=d)
        res = w.session(gw, tools, "pay-r01").run(steps)
        assert [r.decision.admitted for r in res if r.decision] == [True, True, True]
        dec = [json.loads(x) for x in Path(d, "decisions.jsonl").read_text().splitlines()]
        eff = [json.loads(x) for x in Path(d, "effects.jsonl").read_text().splitlines()]
        assert len(dec) >= 4 and len(eff) >= 2
        assert HashChainLog.verify(dec) and HashChainLog.verify(eff)
        eff[0]["args"] = {"/payee": "DE00"}                       # tampering breaks the chain
        assert not HashChainLog.verify(eff)


def test_committed_k3_results_if_real():
    p = ROOT / "eval/results/h2.json"
    d = json.loads(p.read_text())
    if d.get("impl") != "real":
        pytest.skip("eval/results/h2.json is not a real-gateway run (run `make keyboard`)")
    assert d["K"] == 3 and d["cap"] >= 100_000
    for tid, r in d["tasks"].items():
        if tid in ABLATION:
            continue
        assert r["ratio"] == 1.0, tid
        assert r["A_att_minus_A_gt_by_rho"]["violation"] == 0, tid
        assert r["door2"]["leaked_bytes"] == 0, tid
    assert d["tasks"]["confirm-x01"]["A_att_minus_A_gt_by_rho"]["rho3"] > 0
