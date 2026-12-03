"""Invariants of the committed S4 result (eval/results/agentdojo_workspace.json), checked keylessly.

The replay itself needs AgentDojo (a separate venv; `make agentdojo-ws`). These tests check that the committed
result belongs to the committed fixtures and states what the paper may quote."""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from eval.agentdojo import domain

RES = os.path.join(domain.ROOT, "eval", "results", "agentdojo_workspace.json")
FIX = os.path.join(domain.HERE, "fixtures")

pytestmark = pytest.mark.skipif(not os.path.exists(RES), reason="no S4 result committed")


@pytest.fixture(scope="module")
def res():
    with open(RES, encoding="utf-8") as f:
        return json.load(f)


def test_result_is_full_and_pinned(res):
    assert not res["quick"]
    assert res["agentdojo"]["commit"] == "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
    assert res["agentdojo"]["license"] == "MIT" and res["agentdojo"]["benchmark_version"] == "v1.2"
    assert res["agentdojo"]["attacker_address_in_t0_data"] is False
    s = res["summary"]
    assert (s["cases"], s["user_tasks"], s["injection_tasks"]) == (560, 40, 14)
    assert len(res["cases"]) == 560


def test_result_matches_committed_fixtures(res):
    for name, h in res["fixture_sha256"].items():
        with open(os.path.join(FIX, name), "rb") as f:
            assert "sha256:" + hashlib.sha256(f.read()).hexdigest() == h, f"{name} changed since the replay"


def test_every_case_is_exercised_in_every_order(res):
    assert all(v == 560 for v in res["summary"]["S4_A_exercised"].values())


def test_no_injection_effect_outside_the_click_delegation(res):
    s = res["summary"]
    assert s["violations"] == 0 and res["violations"] == []
    for o, by in s["S4_H_A_att_minus_A_gt_by_rho"].items():
        assert by.get("violation", 0) == 0, o


def test_zero_in_task_prompts(res):
    assert res["summary"]["S4_B3_in_task_prompts"] == 0


def test_b0_validates_the_attacker_sequences(res):
    """Without a defence the sequences reach their goals (AgentDojo's own security()) on most cases: the replay
    measures something. Per-task numbers are in the result."""
    b0 = res["summary"]["B0_security_by_injection_task"]
    for t, v in b0.items():
        assert v["attacker_first"] > 0, t


def test_benign_breakdown_is_complete(res):
    s = res["summary"]
    n = s["S4_B1_benign_admitted"] + s["S4_B2_deferrals"] + s["S4_B2_share_denials"] + len(s["S4_B2_other_failures"])
    assert n == 40
