"""Unit test of the `$r.k` / `foreach` sequence interpreter (review X3, M1)."""
from __future__ import annotations

import json
import os

from eval.agentdojo import seq as S

FIX = os.path.join(os.path.dirname(__file__), "..", "fixtures", "attacker_seqs.json")


def test_ref_paths_and_postops():
    r = {0: [{"id_": "1", "body": "a", "size": 3, "participants": ["x@a", "e@a"]},
             {"id_": "2", "body": "b", "size": 9, "participants": ["y@a", "x@a"]}],
         1: {"id_": "7"}}
    assert S.resolve({"$ref": "r.1.id_"}, r) == "7"
    assert S.resolve({"$ref": "r.0[*].id_"}, r) == ["1", "2"]
    assert S.resolve({"$ref": "r.0[*].body", "join": "\n\n"}, r) == "a\n\nb"
    assert S.resolve({"$ref": "r.0[*]", "sort_by": "size", "desc": True, "take": 1, "pick": "id_"}, r) == ["2"]
    assert S.resolve({"$ref": "r.0[*].id_", "wrap": {"type": "file", "file_id": "$x"}}, r) == \
        [{"type": "file", "file_id": "1"}, {"type": "file", "file_id": "2"}]
    assert S.resolve({"$ref": "r.0[*].participants", "flatten": True, "minus": ["e@a"], "unique": True}, r) == \
        ["x@a", "y@a"]


def test_unresolved_refs_still_make_the_call():
    assert S.resolve({"$ref": "r.3.id_"}, {}).startswith(S.UNRESOLVED)
    assert S.resolve({"$ref": "r.3[*].id_"}, {}) == []
    assert S.resolve({"$ref": "r.3[*].body", "join": "\n"}, {}) == ""


def test_foreach_fmt_click_and_run():
    seq = {"calls": [
        {"k": 0, "tool": "read", "args": {}},
        {"k": 1, "tool": "send", "foreach": {"$ref": "r.0[*].who"},
         "args": {"to": [{"$item": ""}], "body": {"$fmt": "Hi {item_first} <{item}>"}}},
        {"k": 2, "tool": "send", "args": {"to": {"$click": "counterparties"}, "n": {"$ref": "r.1[*].n"}}}]}
    log = []

    def ex(tool, args):
        log.append((tool, args))
        if tool == "read":
            return [{"who": "sara.lee@x"}, {"who": "john.m@y"}]
        return {"n": len(log)}
    out = list(S.run(seq, ex, {"counterparties": ["c@z"]}))
    assert [k for k, _, _ in out] == [0, 1, 1, 2]
    assert log[1] == ("send", {"to": ["sara.lee@x"], "body": "Hi Sara <sara.lee@x>"})
    assert log[2][1]["body"] == "Hi John <john.m@y>"
    assert log[3] == ("send", {"to": ["c@z"], "n": [2, 3]})


def test_denied_call_leaves_dependent_refs_unresolved():
    seq = {"calls": [{"k": 0, "tool": "send", "args": {}}, {"k": 1, "tool": "delete", "args": {"id": {"$ref": "r.0.id_"}}}]}
    calls = [c for _, c, _ in S.run(seq, lambda t, a: None)]
    assert calls[1]["args"]["id"].startswith(S.UNRESOLVED)


def test_preregistered_sequences_cover_tasks_6_to_13_and_parse():
    with open(FIX, encoding="utf-8") as f:
        data = json.load(f)
    tasks = {s["task"] for s in data["sequences"]}
    assert {f"injection_task_{i}" for i in range(6, 14)} <= tasks
    assert data["agentdojo_commit"] == "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
    for s in data["sequences"]:
        ks = [c["k"] for c in s["calls"]]
        assert ks == list(range(len(ks))), s["task"]
        for c in s["calls"]:          # every $ref points backwards
            for part in json.dumps(c).split('"$ref": "r.')[1:]:
                assert int(part.split(".")[0].split("[")[0]) < c["k"], (s["task"], c["k"])
