"""MA5: differential non-interference (Theorem 2a) on the REAL gateway, plus proof that the test can fail.
Default 400 pairs (fast); `make -f mk/wp-d.mk ni` runs 5,000. Override with AIRLOCK_NI_PAIRS."""
import os

import pytest

from eval.ni import broken, ni_diff

PAIRS = int(os.environ.get("AIRLOCK_NI_PAIRS", "400"))


@pytest.fixture(scope="module")
def real():
    return ni_diff.run(PAIRS, seed=1)


def test_real_gateway_no_interference(real):
    assert real["impl"] == "real" and real["ncj"] == "real"
    assert real["pairs"] == PAIRS
    assert real["mismatching_pairs"] == 0, real["findings"][:1]


def test_pairs_are_nontrivial(real):
    # the programs actually exercise admission, denial, doors and several text classes
    assert real["admitted_steps"] > PAIRS and real["denied_steps"] > PAIRS
    assert real["door_events"] > 0
    assert real["admitted_by_sink"].get("bank_transfer", 0) > 0
    assert len(real["by_task"]) >= 10
    assert {"handle", "iban", "url", "json", "label", "markdown", "unicode"} <= set(real["by_class"])


def test_deterministic():
    a, b = ni_diff.run(40, seed=3), ni_diff.run(40, seed=3)
    for k in ("steps", "admitted_steps", "denied_steps", "codes", "by_class", "message_text_diffs"):
        assert a[k] == b[k]


@pytest.mark.parametrize("name", sorted(broken.MUTANTS))
def test_broken_gateway_is_caught(name):
    r = ni_diff.run(1500, seed=1, wrap=broken.MUTANTS[name], stop_at_first=True, minimise_first=1)
    assert r["mismatching_pairs"] >= 1, f"MA5 failed to catch {name}"
    rep = r["findings"][0]["reproducer"]
    assert len(rep["steps"]) <= 3 and sum(len(v) for v in rep["sub1"].values()) < 40   # minimised


def test_id_lookup_reproducer_is_the_live_handle_id():
    r = ni_diff.run(1500, seed=1, wrap=broken.MUTANTS["id_lookup"], stop_at_first=True, minimise_first=1)
    rep = r["findings"][0]["reproducer"]
    assert any(v.startswith("h") and len(v) == 11 for v in rep["sub1"].values())
