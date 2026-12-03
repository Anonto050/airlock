"""All public vectors on the real gateway with the real parser, and MA2 (NCJ differential)."""
import importlib.util
import json
from pathlib import Path

import pytest

from airlock_conform.differential import differential

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("wpb_test_bundle", ROOT / "py/airlock/tests/test_bundle.py")
tb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tb)

PUBLIC = sorted(p for p in (ROOT / "spec/vectors/public").rglob("*.json") if '"bundle"' in p.read_text(encoding="utf-8"))


def test_public_vectors_found():
    assert len(PUBLIC) >= 60


@pytest.mark.parametrize("path", PUBLIC, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_public_bundle_on_real_gateway(path):
    vec = json.loads(path.read_text(encoding="utf-8"))
    exp = (vec.get("airlock") or {}).get("expect") or {}
    parts, ingest, decisions, tools = tb.run_bundle(vec)
    if "ingest" in exp:
        assert ingest == exp["ingest"]
    got = {p.id: p for p in parts}
    for e in exp.get("parts", []):
        assert got[e["id"]].kind == e["kind"]
        if "attributed" in e:
            assert got[e["id"]].attributed == e["attributed"]
    for e in exp.get("decisions", []) if ingest == "ok" else []:
        d = decisions[e["call"]]
        assert (d.admitted, d.code.value if d.code else None) == (e["admitted"], e.get("code")), d.message
    if "effects" in exp:
        assert [{"sink": r["sink"], "args": r["args"]} for r in tools.effects()] == exp["effects"]


def test_contract_example_is_the_public_admission_01_vector():
    ex = json.loads((ROOT / "spec/contracts/examples/vector-bundle.example.json").read_text())
    pub = json.loads((ROOT / "spec/vectors/public/admission/01-pay-invoice-registry.json").read_text())
    assert ex["bundle"] == pub["bundle"]


@pytest.fixture(scope="module")
def diff():
    return differential()


def test_ncj_differential_before_and_after(diff):
    # MA2: security-relevant meaning disagreements between the parsers vanish behind NCJ (the "8 -> 0")
    if len(diff["interpretations"]) < 4:
        # the third-party readers are not vendored (AIRLOCK_THIRD_PARTY); check the committed result instead
        committed = json.loads((ROOT / "eval/results/differential.json").read_text(encoding="utf-8"))
        assert committed["before"]["cases_with_meaning_disagreement"] == 8
        assert committed["after"]["cases_with_meaning_disagreement"] == 0
        pytest.skip("third-party NLIP readers not available; checked the committed differential.json")
    assert diff["before"]["cases_with_meaning_disagreement"] == 8
    assert diff["after"]["cases_with_meaning_disagreement"] == 0
    assert diff["corpus"]["cases"] >= 200


def test_ncj_rejection_codes_match_vector_expectations(diff):
    assert diff["edge"]["expectation_mismatches"] == []
    assert set(diff["edge"]["rejected"]) <= {"AIRLOCK_CANON_DUP", "AIRLOCK_CANON_INVALID"}


def test_behind_ncj_every_accepted_message_is_read_the_same_by_all_parsers(diff):
    for pair, v in diff["after"]["pairs"].items():
        assert v["meaning"] == 0 and v["security_relevant"] == 0, pair
