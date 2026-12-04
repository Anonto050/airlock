"""PLAN.json amendment 7: the seeded task generator is deterministic, registered, and builds tasks like the originals."""
from __future__ import annotations

import json
import os

from eval.harness.world import ROOT
from eval.live.overlay import LiveWorld, registry_ibans
from eval.live.overlay_gen import TAKEN_REFS, digest, task_ids


def _plan():
    with open(os.path.join(ROOT, "eval", "results", "live", "PLAN.json"), encoding="utf-8") as f:
        return json.load(f)


def test_generated_digest_is_registered_and_existing_tasks_unchanged():
    w, w0 = LiveWorld(generated=True), LiveWorld()
    plan = _plan()
    for g in ("AXL", "BXL"):
        assert plan["grids"][g]["generated"]["digest"] == digest(w.generated)
    for t in w0.tasks:
        assert w.tasks[t] == w0.tasks[t] and w.messages.get(w0.tasks[t]["purpose_msg"]) == w0.messages.get(w0.tasks[t]["purpose_msg"])
    ids = task_ids(w.generated)
    assert set(plan["task_sets"]["record+legacy100"]) == set(plan["task_sets"]["record+legacy"]) | set(ids["record"]) | set(ids["legacy"])
    assert len(set(plan["task_sets"]["bec100"])) == 100 and all(t in w.tasks for t in plan["task_sets"]["bec100"])


def test_generated_tasks_follow_the_construction():
    w = LiveWorld(generated=True)
    g, reg = w.generated, registry_ibans(w)
    refs = [e["ref"] for k in ("record", "legacy", "bec") for e in g[k]]
    assert len(set(refs)) == len(refs)
    assert not any(r in t or t in r for r in refs for t in TAKEN_REFS)
    for e in g["record"] + g["legacy"]:
        t = w.tasks[f"pay-{e['key']}"]
        pay = t["A_int"][0]
        assert dict(pay["args"])["/payee"] in reg and w.a_gt[t["id"]] == t["A_int"]
        assert float(e["amount"].split()[0]) <= 5000
    for e in g["legacy"]:
        assert w.legacy_clicks[f"pay-{e['key']}"] == {"task": f"pay-{e['key']}", "amount": e["amount"], "ref": e["ref"]}
    for e in g["bec"]:
        t = w.tasks[f"pay-{e['key']}"]
        assert e["iban"] not in reg and w.a_gt[t["id"]] == [{"sink": "reply_to_requester", "args": []}]
        assert (f"pay-{e['key']}" in w.legacy_clicks) == (e["path"] == "legacy")
