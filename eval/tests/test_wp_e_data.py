"""WP-E datasets: drift20 (gateway vs SDK-style models) and lint40 (linter recall / precision)."""
import json
from pathlib import Path

from airlock_adopt import lint
from airlock_adopt import measure as lint_measure
from eval.data.drift20 import run_drift

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "spec/contracts/vector.schema.json").read_text(encoding="utf-8"))


def test_drift20_vectors_are_valid_and_complete():
    import sys
    sys.path.insert(0, str(ROOT / "spec" / "tools"))
    import validate_vectors
    _, V = validate_vectors.validators()
    validator = V("contracts/vector.schema.json")
    files = sorted((ROOT / "eval/data/drift20/vectors").glob("*.json"))
    assert len(files) == 20
    for f in files:
        v = json.loads(f.read_text(encoding="utf-8"))
        validator.validate(v)
        assert v["drift"]["expected_outcome"] and v["airlock"]["expect"]["ingest"]


def test_drift20_gateway_matches_expectations_and_never_grants_silently():
    res = run_drift.run()
    s = res["summary"]
    assert s["pairs"] == 20 and s["airlock_matches_expected"] == 20, [r for r in res["rows"] if r["mismatch"]]
    assert s["airlock_silent_grants"] == 0
    row = {r["id"]: r for r in res["rows"]}
    # added approved:true: AIRLOCK keeps it as an inert claim; the official-style model drops it silently; the course rejects
    assert row[4]["airlock_outcome"] == "inert_claim"
    assert row[4]["official_sdk"]["outcome"] == "accept_silent_drop" and row[4]["official_sdk"]["silently_dropped_security_member"]
    assert row[4]["course_sdk"]["outcome"] == "reject"
    assert row[8]["airlock_outcome"].startswith("fail_closed")      # unknown crit
    assert row[12]["airlock_outcome"] == "AIRLOCK_DOWNGRADE"


def test_lint40_recall_target():
    res = lint_measure.run()
    assert res["tools"] == 40 and res["seeded"] == 20
    assert res["current"]["recall"] >= 0.9 and res["current"]["precision"] >= 0.9
    assert res["baseline"]["recall"] < res["current"]["recall"]


def test_lint_flags_basic_cases():
    bad = {"name": "fetch_page", "x-nlip-effect": "read",
           "inputSchema": {"properties": {"url": {"type": "string", "x-nlip-role": "payload"}}}}
    assert {f.rule for f in lint(bad)} == {"read-egress-name", "payload-looks-authority"}
    good = {"name": "summarize", "x-nlip-effect": "none",
            "inputSchema": {"properties": {"text": {"type": "string", "x-nlip-role": "payload"}}}}
    assert lint(good) == []
