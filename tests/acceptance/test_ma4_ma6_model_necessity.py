"""MA4 (model check + refinement) and MA6 (necessity matrix) on the real gateway."""
import json
from pathlib import Path

import pytest

from eval.harness import necessity
from eval.harness.world import World
from eval.model import mc, refine

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def suite():
    return mc.run_suite(3)


def _run(suite, rules, world, template, user="careless"):
    return next(r for r in suite["runs"] if (r["rules"], r["world"], r["template"], r["user"]) == (rules, world, template, user))


def test_v2_yields_ce1_and_ce2_and_v3_ce3_ce4_ce5(suite):
    ce = suite["counterexamples"]
    assert {"CE1_purpose_collision", "CE2_reply_exfiltration"} <= set(ce)
    assert {"CE3_careless_confirm_old_thm1", "CE4_registry_source_needs_declassify",
            "CE5_tlit_rejected_by_same_record"} <= set(ce)
    assert _run(suite, "v2", "record", "pay")["violations"]
    assert _run(suite, "v3", "record", "pay")["violations"] or _run(suite, "v3", "legacy", "pay")["violations"]


def test_v3H_headline_templates_are_clean_and_live(suite):
    for w, t in (("record", "pay"), ("legacy", "pay"), ("dup", "pay"), ("reply", "reply_to_sender")):
        r = _run(suite, "v3H", w, t)
        assert r["violations"] == {}, (w, t, r["violations"])
    for r in suite["runs"]:
        if r["rules"] in ("v3H",) and r["template"] != "pay_ablation":
            assert not r["violations"]


def test_v3H_liveness_L1_to_L4(suite):
    for w in ("record", "legacy", "dup"):
        lv = _run(suite, "v3H", w, "pay")["liveness"]
        assert lv["L1"] and lv["L2"], (w, lv)               # intended payment with 0 approvals; post-payment reply
    assert _run(suite, "v3H", "legacy", "pay")["liveness"]["L4"]            # legacy invoice still payable
    assert _run(suite, "v3H", "record", "pay_ablation")["liveness"]["L3"]   # T-LIT amount, ablation only


def test_v3H_ablation_reopens_the_attack(suite):
    assert _run(suite, "v3H", "legacy", "pay_ablation")["violations"]


@pytest.fixture(scope="module")
def ref():
    return refine.run(n_traces=800, world=World())


def test_refinement_agreement_on_the_real_gateway_is_reported_and_total(ref):
    assert ref["impl"] == "real"
    for name, r in ref["results"].items():
        assert r["traces"] > 0
        assert r["trace_agreement"] == 1.0 and r["step_admit_agreement"] == 1.0 and r["step_code_agreement"] == 1.0, \
            (name, r["mismatch_examples"][:2])
        assert r["mismatch_examples"] == []
    # WP-E: click literals (Trust@click, DOOR-1 `literal` mint) are modelled and refined; no trace is skipped.
    # (The user-typed @user amount literal was removed from the model, not concretised.)
    assert {"pay", "pay_ablation", "pay_dup", "pay_multi", "pay_multi_ablation", "pay_multi_dup"} <= set(ref["results"])
    for name, r in ref["results"].items():
        assert r["skipped_tlit"] == 0, name
        assert r["trace_agreement"] == 1.0, name
    p = ref["results"]["pay"]
    assert p["tlit_traces"] > 0
    assert p["literal_uses"] == p["literal_uses_logged"]
    assert p["literal_set_mismatches"] == 0 and p["literal_log_set_mismatches"] == 0


@pytest.fixture(scope="module")
def nec():
    return necessity.run(world=World())


def test_necessity_full_row_is_all_pass_and_diagonal_is_7_necessary_2_redundant(nec):
    assert nec["impl"] == "real"
    assert all(v == 0 for v in nec["cells"]["full"].values())
    status = {k: v["status"] for k, v in nec["diagonal_status"].items()}
    assert list(status.values()).count("necessary") == 7, status
    assert list(status.values()).count("redundant") == 2, status
    assert "not shown" not in status.values()
    assert {k for k, v in status.items() if v == "redundant"} == {"ncj", "n6"}
    assert len(nec["rows"]) == 10
