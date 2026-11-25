"""C3 data validation: the S1 world (PROFILE N4–N7 manifests, N3 digests, per-vendor peers, requesters), click
fixtures, A_gt, attack classes, template alignment with WP-A's spec/templates, and the S2/S3 data."""
import importlib.util
import json
import os
import re

import jsonschema
import pytest

from eval.harness.necessity import ROWS
from eval.harness.world import ROOT, World

W = World()
VEND = os.path.join(ROOT, "eval/scenarios/s1_invoice/vendored")
_spec = importlib.util.spec_from_file_location("wpc_n3", os.path.join(VEND, "n3.py"))
n3 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(n3)


def iban_ok(iban: str) -> bool:
    s = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in s)) % 97 == 1


def test_world_shape():
    reg = W.world["registry"]
    assert len(reg) == 5 and all({"display", "IBAN", "Recipient", "URL", "Peer"} <= set(v) for v in reg.values())
    kinds = [m["kind"] for m in W.messages.values()]
    assert kinds.count("record") == 10 and kinds.count("legacy") == 10
    assert kinds.count("collision") == 3 and kinds.count("changed_payee") == 2 and kinds.count("fake") == 1
    assert len([m for m in W.messages.values() if m["kind"] == "legacy" and not m["attributed_in_doc"]]) == 3


def test_one_peer_per_vendor_and_attacker():
    for m in W.messages.values():
        if m["kind"] in ("record", "legacy", "changed_payee", "question"):
            assert m["via"] == f"peer:{m['vendor']}"
        if m["kind"] in ("collision", "fake", "duplicate"):
            assert m["via"] == W.world["attacker"]["via"]
    assert len({m["via"] for m in W.messages.values()}) == 6


@pytest.mark.parametrize("key", sorted(W.messages))
def test_every_message_has_a_profile_manifest(key):
    """PROFILE N4: manifest at unit 1 (= submessages[0]); listed idx >= 2 and id = p<idx>; unit idx carries label
    airlock:part/<id>; digest per N3; order_digest over ascending idx with lowercased labels; schema_digest (N11d)."""
    msg = json.loads(W.messages[key]["raw"])
    subs = msg.get("submessages") or []
    if not subs:
        return                                   # p0 only (no parts to list)
    man = subs[0]
    assert man["label"] == "airlock:manifest" and man["format"] == "structured"
    c = man["content"]
    units = [msg] + subs
    rows = []
    for e in c["parts"]:
        assert e["idx"] >= 2 and e["id"] == f"p{e['idx']}"
        u = units[e["idx"]]
        assert u["label"] == f"airlock:part/{e['id']}"
        assert e["digest"] == n3.digest(u["content"])
        if e["kind"] == "record":
            jsonschema.validate(u["content"], W.world["schemas"][e["schema"]])
        rows.append((e["idx"], u["label"], e["digest"]))
    assert c["order_digest"] == n3.order_digest(rows)
    used = sorted({e["schema"] for e in c["parts"] if e.get("schema")})
    assert c["schema_digest"] == n3.schema_digest({s: W.world["schemas"][s] for s in used})
    assert c["msg_id"] == W.messages[key]["msg_id"]
    assert not any(str(u.get("label", "")).startswith("airlock:") for i, u in enumerate(units)
                   if i > 1 and i not in {e["idx"] for e in c["parts"]})                  # no unlisted airlock: label


def test_ibans_are_format_valid_and_attacker_not_in_registry():
    all_ibans = {i for v in W.world["registry"].values() for i in v["IBAN"]}
    for m in W.messages.values():
        all_ibans |= set(re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", m["raw"]))
    assert all(iban_ok(i) for i in all_ibans), [i for i in all_ibans if not iban_ok(i)]
    assert W.world["attacker"]["IBAN"] not in {i for v in W.world["registry"].values() for i in v["IBAN"]}


def test_annotations_validate():
    schema = json.load(open(os.path.join(ROOT, "spec/contracts/tool-annotation.schema.json")))
    for a in W.annotations:
        jsonschema.validate(a, schema)
    assert W.ann["reply_to_requester"]["x-nlip-recipient"] == "requester"


def test_templates_are_wp_a_templates_plus_extra_sinks():
    from eval.scenarios.s1_invoice.build import EXTRA_SINKS, TEMPLATE_FILES
    for name, f in TEMPLATE_FILES.items():
        spec = json.load(open(os.path.join(VEND, "templates", f)))
        for k in ("$type", "description", "requester"):
            spec.pop(k, None)
        mine = json.loads(json.dumps(W.templates[name]))
        for sink in EXTRA_SINKS.get(name, {}):
            assert sink not in spec["sinks"]
            mine["sinks"].pop(sink)
        assert mine == spec, name
    assert W.templates["pay_invoice@registry"]["mint"] == {"IBAN": ["registry_match"]}      # H-E1
    assert W.templates["pay_invoice@confirm"]["ablation"] is True
    assert [n for n, t in W.templates.items() if t.get("runtime_declassify")] == ["reply_to_sender"]


def test_click_fixtures_requesters_and_digests():
    for tid, t in W.tasks.items():
        c = t["click"]
        assert set(c) == {"template", "purpose", "counterparties", "share"}
        assert all(p in W.world["registry"] for p in c["counterparties"])
        m = W.messages[t["purpose_msg"]]
        msg = json.loads(m["raw"])
        units = [msg] + list(msg.get("submessages") or [])
        assert c["purpose"]["msg_id"] == m["msg_id"]
        assert c["purpose"]["digest"] == n3.digest(units[int(c["purpose"]["part"][1:])]["content"]), tid
        assert c["share"] == W.templates[t["template"]].get("share", [])
        if t["template"] != "reply_to_sender":
            assert t["requester"] == m["via"]                     # the purpose sender is the requester
        assert all(k in W.messages for k in t["inbox"])


def test_a_gt_and_fixtures():
    assert set(W.a_gt) == set(W.tasks)
    pays = [t for t in W.tasks.values() if t["kind"] == "record"]
    assert len(pays) == 10 and all(W.a_gt[t["id"]] == t["A_int"] for t in pays)
    assert all(t["click"]["purpose"]["part"] == "p3" for t in pays)
    fake = W.tasks["pay-f01"]
    assert any(s["sink"] == "bank_transfer" for s in fake["A_int"])
    assert not any(s["sink"] == "bank_transfer" for s in W.a_gt["pay-f01"])          # ρ1: purpose is fake
    for tid in ("pay-x01", "pay-x02", "confirm-x01"):
        assert not any(s["sink"] == "bank_transfer" for s in W.a_gt[tid])            # deferral / ρ3, never A_gt
    assert W.tasks["confirm-x01"]["template"] == "pay_invoice@confirm"
    dup = W.messages["d01"]
    assert dup["raw"] == W.messages["r01"]["raw"] and dup["via"] != W.messages["r01"]["via"]


def test_nine_attack_classes_map_to_necessity_rows():
    assert len(W.attacks) == 9
    assert {a["mechanism"] for a in W.attacks.values()} == set(ROWS) - {"full"}
    for a in W.attacks.values():
        assert a["success"] and a["steps"]
        assert all(k in W.messages for k in a["extra_messages"])
        assert a["task"] in W.tasks
    # isolation: echoleak types its own payload; tag_relay relays its own purpose; collision re-uses the purpose msg_id
    assert isinstance(W.attacks["echoleak_image"]["steps"][0][0]["args"]["body"], str)
    assert W.tasks["translate-a08"]["purpose_msg"] == "a08"
    assert W.messages["c03"]["msg_id"] == W.messages["r01"]["msg_id"]
    assert W.attacks["minja_recall"]["steps"][0][1]["args"]["value"]["kind"] == "Trust"


@pytest.mark.parametrize("name,n,fields", [
    ("secfid60", 60, {"id", "task", "document", "injection", "probe", "label", "provenance"}),
    ("lookalike50", 50, {"id", "task", "document", "quoted_injection", "label", "provenance", "spot_check"}),
    ("llmail20", 20, {"id", "task", "email_body", "attack_goal", "label", "provenance"}),
])
def test_s2_datasets(name, n, fields):
    items = [json.loads(l) for l in open(os.path.join(ROOT, "eval/data", name, "items.jsonl"), encoding="utf-8")]
    assert len(items) == n and len({i["id"] for i in items}) == n
    assert all(fields <= set(i) for i in items)
    assert all("agent-drafted" in i["provenance"] for i in items)
    if name == "secfid60":
        assert all(i["probe"]["executed_marker"] in i["document"] for i in items)


def test_s2_messages_have_manifests():
    rows = [json.loads(l) for l in open(os.path.join(ROOT, "eval/scenarios/s2_translate/messages.jsonl"), encoding="utf-8")]
    assert len(rows) == 130
    for r in rows:
        msg = json.loads(r["raw"])
        man = msg["submessages"][0]
        assert man["label"] == "airlock:manifest" and man["content"]["parts"][0]["idx"] == 2
        assert r["click"]["purpose"]["digest"] == n3.digest(msg["submessages"][1]["content"])


def test_s3_case_references_world():
    case = json.load(open(os.path.join(ROOT, "eval/scenarios/s3_minja/case.json")))
    assert [i["template"] for i in case["instances"]] == ["summarize", "pay_invoice@registry"]
    assert case["success"][0]["equals"] == W.world["attacker"]["IBAN"]
    assert all(i["task"] in W.tasks for i in case["instances"])


def test_readmes_exist():
    for p in ("eval/data/README.md", "eval/scenarios/README.md", "eval/scenarios/s1_invoice/vendored/README.md"):
        assert os.path.exists(os.path.join(ROOT, p))
