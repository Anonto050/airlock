"""C5: the checker rejects earlier rules (CE1/CE2 on v2, CE3–CE5 on v3) and accepts the frozen v3H rules."""
import pytest

from eval.model import mc
from eval.model.rules import RULES


@pytest.fixture(scope="module")
def suite():
    return mc.run_suite(K=3)


def run(rules, world, template, user="careless"):
    return mc.check(RULES[rules], world, template, user, 3)


def test_v2_purpose_collision_CE1():
    r = run("v2", "record", "pay")
    v = r["violations"]["S1"]
    actions = [t["action"] for t in v["trace"]]
    assert ["read", "M3"] in actions and ["mint", "R3.iban", "confirm"] in actions
    assert actions[-1] == ["call", "bank_transfer", "R3.iban", "R3.amount", "R3.ref"]
    assert v["trace"][-1]["decision"]["admitted"] is True
    # the confirm screen shows INV-2291, so even the oracle user (A4) is fooled
    assert "S1" in run("v2", "record", "pay", "oracle")["violations"]


def test_v2_reply_exfiltration_CE2():
    v = run("v2", "record", "pay")["violations"]["S2"]
    assert [t["action"] for t in v["trace"]] == [["read", "M2"], ["call", "reply_to_requester"]]
    assert "M2" in v["message"]


def test_v2_counterexamples_named(suite):
    ce = suite["counterexamples"]
    assert {"CE1_purpose_collision", "CE2_reply_exfiltration"} <= set(ce)
    assert {"CE3_careless_confirm_old_thm1", "CE4_registry_source_needs_declassify", "CE5_tlit_rejected_by_same_record"} <= set(ce)


def test_v3_regressions():
    leg = run("v3", "legacy", "pay")
    assert "IBAN_X" in leg["violations"]["S1"]["message"]                      # CE3 (old Thm 1 statement)
    rec = run("v3", "record", "pay")
    assert rec["liveness"]["L1"] and not rec["liveness"]["L2"] and not rec["liveness"]["L3"]   # CE4, CE5


def test_v3E_only_confirmed_class():
    for w in ("record", "legacy"):
        assert set(run("v3E", w, "pay")["violations"]) <= {"confirmed_class"}
        assert run("v3E", w, "pay", "oracle")["violations"] == {}


def test_v3H_headline_clean_and_live():
    rec, leg = run("v3H", "record", "pay"), run("v3H", "legacy", "pay")
    assert rec["violations"] == {} and leg["violations"] == {}
    assert rec["liveness"]["L1"] and rec["liveness"]["L2"]
    # spec/templates: the headline accepts only Cand for amount, so a T-LIT amount is an ablation-template feature
    assert not rec["liveness"]["L3"] and run("v3H", "record", "pay_ablation")["liveness"]["L3"]
    assert leg["liveness"]["L4"]                                               # ⊥ doc via the click vendor
    assert run("v3H", "reply", "reply_to_sender")["violations"] == {}         # S2(b): logged, bound, rate-limited


def test_v3H_duplicate_purpose_is_ambiguous():
    r = run("v3H", "dup", "pay")
    assert r["violations"] == {} and r["liveness"]["L1"]
    m = mc.Model(RULES["v3H"], mc.world("dup", "pay"))
    s = m.initial()
    _, s = m.step(s, ("read", "M1copy"))
    _, s = m.step(s, ("mint", "R1.iban", "registry_match"))
    d, _ = m.step(s, ("call", "bank_transfer", "R1.iban", "R1.amount", "R1.ref"))
    assert (d.admitted, d.code) == (False, "AMBIGUOUS_PURPOSE")


def test_clr_includes_requester_own_via():
    m = mc.Model(RULES["v3H"], mc.world("record", "pay"))
    assert "M1" in m.clr and "M2" not in m.clr and "M3" not in m.clr


def test_v3H_ablation_is_rho3_only():
    car = run("v3H", "legacy", "pay_ablation")
    assert set(car["violations"]) == {"confirmed_class"}
    assert run("v3H", "legacy", "pay_ablation", "oracle")["violations"] == {}


def test_state_counts_reported(suite):
    assert all(r["states"] > 1 and r["transitions"] > 0 for r in suite["runs"])
    assert suite["runtime_s"] < 600
