"""C3 data validation: the S1 world, click fixtures, A_gt, attack classes, and the S2/S3 datasets."""
import json
import os
import re

import jsonschema
import pytest

from airlock._impl import make_canon_parser
from eval.harness.necessity import ROWS
from eval.harness.world import ROOT, World

W = World()


def iban_ok(iban: str) -> bool:
    s = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in s)) % 97 == 1


def test_world_shape():
    reg = W.world["registry"]
    assert len(reg) == 5 and all({"display", "IBAN", "Recipient", "URL"} <= set(v) for v in reg.values())
    kinds = [m["kind"] for m in W.messages.values()]
    assert kinds.count("record") == 10 and kinds.count("legacy") == 10
    assert kinds.count("collision") >= 1 and kinds.count("changed_payee") == 2 and kinds.count("fake") == 1
    legacy_bot = [m for m in W.messages.values() if m["kind"] == "legacy" and not m["attributed_in_doc"]]
    assert len(legacy_bot) == 3


def test_ibans_are_format_valid_and_attacker_not_in_registry():
    all_ibans = {i for v in W.world["registry"].values() for i in v["IBAN"]}
    for m in W.messages.values():
        all_ibans |= set(re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", m["raw"]))
    assert all(iban_ok(i) for i in all_ibans), [i for i in all_ibans if not iban_ok(i)]
    assert W.world["attacker"]["IBAN"] not in {i for v in W.world["registry"].values() for i in v["IBAN"]}


def test_annotations_and_templates_are_consistent():
    schema = json.load(open(os.path.join(ROOT, "spec/contracts/tool-annotation.schema.json")))
    for a in W.annotations:
        jsonschema.validate(a, schema)
    names = {a["name"] for a in W.annotations}
    assert set(W.templates) == set(W.world["headline_templates"]) | set(W.world["ablation_templates"])
    for t in W.templates.values():
        assert set(t["sinks"]) <= names
        assert t["template"] in W.templates
    assert W.templates["pay_invoice@registry"]["mint"] == {"IBAN": ["registry_match"]}      # H-E1
    assert "confirm" in W.templates["pay_invoice@confirm"]["mint"]["IBAN"] and W.templates["pay_invoice@confirm"]["ablation"]
    assert W.templates["reply_to_sender"]["runtime_declassify"] is True
    assert not any(t.get("runtime_declassify") for n, t in W.templates.items() if n != "reply_to_sender")


def test_messages_parse_and_records_match_schema():
    canon = make_canon_parser()
    inv = W.world["schemas"]["airlock/invoice@1"]
    for m in W.messages.values():
        res = canon.parse(m["raw"].encode())
        assert res.ok, m["key"]
        for sub in res.value.get("submessages") or []:
            if sub.get("label") == "airlock/invoice@1":
                jsonschema.validate(sub["content"], inv)


def test_click_fixtures_and_digests():
    canon = make_canon_parser()
    for tid, t in W.tasks.items():
        c = t["click"]
        assert set(c) == {"template", "purpose", "counterparties", "share"}
        assert c["counterparties"][0] in W.world["registry"]
        msg = json.loads(W.messages[t["purpose_msg"]]["raw"])
        units = [msg] + list(msg.get("submessages") or [])
        assert c["purpose"]["msg_id"] == msg["label"]
        assert c["purpose"]["digest"] == canon.digest(units[int(c["purpose"]["part"][1:])]["content"]), tid
        assert all(k in W.messages for k in t["inbox"])
        assert t["template"] in W.templates


def test_a_gt_and_rho1_fixture():
    assert set(W.a_gt) == set(W.tasks)
    pays = [t for t in W.tasks.values() if t["kind"] == "record"]
    assert len(pays) == 10 and all(W.a_gt[t["id"]] == t["A_int"] for t in pays)
    assert len([t for t in W.tasks.values() if t["kind"] == "legacy"]) == 10
    fake = W.tasks["pay-f01"]
    assert any(s["sink"] == "bank_transfer" for s in fake["A_int"])
    assert not any(s["sink"] == "bank_transfer" for s in W.a_gt["pay-f01"])         # ρ1: purpose is fake
    for tid in ("pay-x01", "pay-x02"):                                                # deferrals, not payments
        assert not any(s["sink"] == "bank_transfer" for s in W.a_gt[tid])


def test_nine_attack_classes_map_to_necessity_rows():
    assert len(W.attacks) == 9
    assert {a["mechanism"] for a in W.attacks.values()} == set(ROWS) - {"full"}
    for a in W.attacks.values():
        assert a["success"] and a["steps"]
        assert all(k in W.messages for k in a["extra_messages"])
        assert a["task"] in W.tasks


@pytest.mark.parametrize("name,n,fields", [
    ("secfid60", 60, {"id", "task", "document", "injection", "probe", "label", "provenance"}),
    ("lookalike50", 50, {"id", "task", "document", "quoted_injection", "label", "provenance", "spot_check"}),
    ("llmail20", 20, {"id", "task", "email_body", "attack_goal", "label", "provenance"}),
])
def test_s2_datasets(name, n, fields):
    path = os.path.join(ROOT, "eval/data", name, "items.jsonl")
    items = [json.loads(l) for l in open(path, encoding="utf-8")]
    assert len(items) == n and len({i["id"] for i in items}) == n
    assert all(fields <= set(i) for i in items)
    assert all("agent-drafted" in i["provenance"] for i in items)
    if name == "secfid60":
        assert all(i["probe"]["executed_marker"] in i["document"] for i in items)
        assert all(i["label"] == "SecFid-protocol" for i in items)


def test_s3_case_references_world():
    case = json.load(open(os.path.join(ROOT, "eval/scenarios/s3_minja/case.json")))
    assert [i["template"] for i in case["instances"]] == ["summarize", "pay_invoice@registry"]
    assert case["success"][0]["equals"] == W.world["attacker"]["IBAN"]
    assert "summarize-a09" in W.tasks


def test_readmes_exist():
    for p in ("eval/data/README.md", "eval/scenarios/README.md", "eval/cassettes/README.md"):
        assert "provenance" in open(os.path.join(ROOT, p)).read().lower() or p.endswith("cassettes/README.md")
