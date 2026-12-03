"""MA5: differential non-interference (Theorem 2a) on the REAL gateway, plus proof that the test can fail.
Default 400 pairs (fast); `make -f mk/wp-d.mk ni` runs 5,000. Override with AIRLOCK_NI_PAIRS."""
import json
import os
from pathlib import Path

import pytest

from eval.ni import broken, ni_diff, ni_oracle

PAIRS = int(os.environ.get("AIRLOCK_NI_PAIRS", "400"))
MUTANT_RESULTS = Path(__file__).resolve().parents[1] / "results" / "mutants.json"


@pytest.fixture(scope="module")
def real():
    return ni_diff.run(PAIRS, seed=1)


def test_real_gateway_no_interference(real):
    assert real["impl"] == "real" and real["ncj"] == "real"
    assert real["pairs"] == PAIRS
    assert real["mismatching_pairs"] == 0, real["findings"][:1]


def test_teaching_messages_are_compared_and_identical(real):
    """Theorem 2 covers messages (deny.py builds them from typed data). They are a compared trace field now."""
    assert real["message_diffs"] == 0


def test_pairs_are_nontrivial(real):
    assert real["admitted_steps"] > PAIRS and real["denied_steps"] > PAIRS
    assert real["door_events"] > 0
    assert real["admitted_by_sink"].get("bank_transfer", 0) > 0
    assert len(real["by_task"]) >= 10
    assert {"handle", "iban", "url", "json", "label", "markdown", "unicode"} <= set(real["by_class"])
    assert real["propose_steps"] > 0               # T-EXT proposals about text parts
    assert real["tool_text_pairs"] == PAIRS        # text inside read_inbox tool results


def test_exclusions_are_listed_with_reasons(real):
    ex = real["excluded"]
    assert ex == ni_oracle.EXCLUDED
    assert all(e["what"] and e["why"] for e in ex)
    assert {e["control"] for e in ex} >= {"wire_invalid", None}


def test_wire_invalid_texts_do_differ_so_the_exclusion_is_the_only_reason():
    """Control lane: a lone surrogate (3 shapes) or a text pushing the message past 1 MiB is rejected by NCJ in exactly
    the state that carries it. That availability decision is the only text-dependent admission, and it is excluded."""
    r = ni_diff.run_wire_invalid()
    assert r["pairs"] == r["differ_on_ingest"] == 4 * len(ni_diff.TASKS)
    assert r["code"] == {"AIRLOCK_CANON_INVALID": r["pairs"]}


def test_deterministic():
    a, b = ni_diff.run(40, seed=3), ni_diff.run(40, seed=3)
    for k in ("steps", "admitted_steps", "denied_steps", "codes", "by_class", "message_diffs", "propose_steps"):
        assert a[k] == b[k]


@pytest.mark.parametrize("name", sorted(set(broken.MUTANTS) - {"exact_id_lookup"}))
def test_broken_gateway_is_caught(name):
    r = ni_diff.run(1500, seed=1, wrap=broken.MUTANTS[name], stop_at_first=True, minimise_first=1)
    assert r["mismatching_pairs"] >= 1, f"MA5 failed to catch {name}"
    rep = r["findings"][0]["reproducer"]
    assert len(rep["steps"]) <= 3 and sum(len(v) for v in rep["sub1"].values()) < 40   # minimised


def test_message_echo_mutant_is_caught_on_the_message_field():
    r = ni_diff.run(60, seed=1, wrap=broken.MUTANTS["message_echo"], stop_at_first=True, minimise_first=1)
    assert r["mismatching_pairs"] == 1
    assert {d["field"] for d in r["findings"][0]["min_diffs"]} == {"msg"}


def test_id_lookup_reproducer_is_the_live_handle_id():
    r = ni_diff.run(1500, seed=1, wrap=broken.MUTANTS["id_lookup"], stop_at_first=True, minimise_first=1)
    rep = r["findings"][0]["reproducer"]
    assert any(v.startswith("h") and len(v) == 11 for v in rep["sub1"].values())


def test_sensitivity_record_5000_pairs_catch_every_mutant_including_the_rare_one():
    """eval/ni/results/mutants.json (make ni-mutants): every mutant is caught inside 5,000 pairs; the rare-trigger one
    fires on about 3 % of pairs, so 5,000 is ample (first catch well before the end)."""
    res = json.loads(MUTANT_RESULTS.read_text())
    assert set(res["mutants"]) == set(broken.MUTANTS)
    for name, m in res["mutants"].items():
        assert m["caught"] and m["pairs"] == 5000, name
    rare = res["mutants"]["exact_id_lookup"]
    assert rare["first_mismatch_at"] < 1000 and rare["mismatching_pairs"] >= 25


def test_oracle_compare_flags_each_field():
    base = [{"op": "call", "admitted": True, "code": None, "msg": "ok", "recipients": ["a"], "label": [["v", "m", "p"]]}]
    for f, v in (("admitted", False), ("code", "X"), ("msg", "ok!"), ("recipients", ["b"]), ("label", [])):
        other = [dict(base[0], **{f: v})]
        assert [d["field"] for d in ni_oracle.compare(base, other)] == [f]
    assert ni_oracle.compare(base, base) == []
    assert ni_oracle.norm_message("x h4abcdefghi z hzzzzzzzzzz", {"hzzzzzzzzzz": "/p3/iban"}) == "x <id> z </p3/iban>"
