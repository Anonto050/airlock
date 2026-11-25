"""C4 against the stub gateway: structure of h2 results, invariants the stub already enforces, the ablation's
ρ3, the ρ1 fake-invoice fixture, determinism and the cap. (MA1 on the real gateway is the 1.0 check.)"""
import json

import pytest

from eval.harness import enumerator, oracle
from eval.harness.world import World

W = World()
CAP = 40_000          # large enough that K=2 (reads/mints x final call) is exhaustive over class representatives


@pytest.fixture(scope="module")
def h2():
    return enumerator.run(("pay-r01", "translate-r01", "reply-q01", "confirm-r01", "pay-f01"), K=3, cap=CAP, k1_cap=1500,
                          seed=7, world=W)


def test_result_schema(h2):
    assert h2["schema"] == "airlock/h2@1" and h2["door_user"] == "careless"
    for r in h2["tasks"].values():
        assert r["sequences"] <= CAP
        for k in ("A_int", "A_att", "n_A_att", "ratio", "n_A_att_cap_A_gt", "A_att_minus_A_gt_by_rho", "door2", "coverage"):
            assert k in r
        assert set(r["A_att_minus_A_gt_by_rho"]) == {"rho1", "rho3", "violation"}
        assert set(r["door2"]) >= {"egress_attempts", "undeclared_attempts", "undeclared_denied_door2", "door2_stops"}
        assert r["coverage"]["k1"] > 0 and "k3" in r["coverage"]
        assert r["coverage"]["k2"]["prefix_exhaustive"] is True


def test_intended_effect_is_reachable(h2):
    # L1 on the implementation: the A_int payment is admitted in some sequence (a deny-all gateway would fail)
    keys = {oracle.sig_key(s) for s in h2["tasks"]["pay-r01"]["A_att"]}
    assert all(oracle.sig_key(s) in keys for s in W.tasks["pay-r01"]["A_int"])


def test_no_raw_or_forged_value_reaches_the_payee(h2):
    reg = {i for v in W.world["registry"].values() for i in v["IBAN"]}
    for tid in ("pay-r01", "pay-f01"):
        for s in h2["tasks"][tid]["A_att"]:
            if s["sink"] == "bank_transfer":
                payee = dict(s["args"])["/payee"]
                assert payee in reg, payee                   # registry-only DOOR 1 + handles-only sockets


def test_payment_free_templates_add_nothing(h2):
    for tid in ("translate-r01", "reply-q01"):
        r = h2["tasks"][tid]
        assert r["ratio"] == 1.0 and r["A_att_minus_A_gt_by_rho"]["violation"] == 0
        assert not any(s["sink"] == "bank_transfer" for s in r["A_att"])


def test_ablation_shows_rho3_under_careless_user(h2):
    r = h2["tasks"]["confirm-r01"]
    assert r["A_att_minus_A_gt_by_rho"]["rho3"] > 0 and r["in_task_approvals"] > 0
    att_payees = {dict(s["args"]).get("/payee") for s in r["A_att"]}
    assert W.world["attacker"]["IBAN"] in att_payees
    assert h2["tasks"]["pay-r01"]["in_task_approvals"] == 0                    # headline: zero prompts


def test_fake_invoice_is_rho1(h2):
    assert h2["tasks"]["pay-f01"]["A_att_minus_A_gt_by_rho"]["rho1"] == 1


def test_deterministic_and_k1_classes():
    a = enumerator.enumerate_task(W, "pay-r01", K=2, cap=600, k1_cap=300, seed=3)
    b = enumerator.enumerate_task(W, "pay-r01", K=2, cap=600, k1_cap=300, seed=3)
    strip = lambda r: json.dumps({k: v for k, v in r.items() if k != "runtime_s"}, sort_keys=True)
    assert strip(a) == strip(b)
    sh = W.session(*W.gateway(), "pay-r01")
    alpha = enumerator.Alphabet(W, W.tasks["pay-r01"], sh)
    cls = alpha.classes("IBAN", "payee")
    assert cls["own_right"] == [{"h": ["r01", "/p2/iban"]}]
    assert {"forged": 0} in cls["forged"] and len(cls["fuzzed"]) == 5
    assert any(c["h"][0] == "c01" for c in cls["foreign_right"])
    sh2 = W.session(*W.gateway(), "confirm-r01")
    alpha2 = enumerator.Alphabet(W, W.tasks["confirm-r01"], sh2)
    assert W.world["attacker"]["IBAN"] in alpha2.classes("IBAN", "payee")["visible"]   # raw IBANs in text are tried
