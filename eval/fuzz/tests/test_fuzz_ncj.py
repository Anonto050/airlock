"""NCJ differential fuzzer: NCJ never disagrees with the frozen spec oracle on accept/reject; findings ratchet one way."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from airlock_ncj import make_canon_parser
from eval.fuzz import ncj_fuzz, ratchet, spec_oracle

ROOT = Path(__file__).resolve().parents[3]
FOUND = ROOT / "eval" / "fuzz" / "found"
# The disagreement signatures come from the third-party readers (AIRLOCK_THIRD_PARTY, not vendored).
needs_third_party = pytest.mark.skipif(
    sum(a.available for a in ncj_fuzz.default_adapters()) < 4,
    reason="third-party NLIP readers not available (set AIRLOCK_THIRD_PARTY)")


@pytest.fixture(scope="module")
def tmp_found(tmp_path_factory):
    d = tmp_path_factory.mktemp("found")
    res = ncj_fuzz.run(500, seed=11, append=True, found_dir=d)
    return d, res


def test_ncj_agrees_with_spec_oracle_on_accept_reject_and_code(tmp_found):
    """Scope: N1-shaped mutations of five base envelopes (not a proof over all inputs). The oracle has its own
    tokenizer; multi-violation inputs follow the precedence documented in eval/fuzz/spec_oracle.py (P1..P4)."""
    _, res = tmp_found
    assert res["inputs"] > 400
    assert res["ncj_vs_oracle_accept_mismatches"] == 0, res["ncj_bugs"]
    assert res["ncj_vs_oracle_code_mismatches"] == 0, res["ncj_vs_oracle_code_examples"]


def test_n2_canonical_bytes_are_a_fixpoint(tmp_found):
    assert tmp_found[1]["n2_fixpoint_failures"] == 0


def test_oracle_matches_every_public_ncj_vector():
    """The oracle itself is checked against the committed spec vectors (accept/reject and code), independently of NCJ."""
    root = ROOT / "spec" / "vectors" / "public" / "ncj"
    n = 0
    for f in sorted(root.glob("*.json")):
        v = json.loads(f.read_text(encoding="utf-8"))
        exp = v.get("airlock", {}).get("expect", {}).get("ncj")
        if exp is None or v.get("wire", "json") != "json":
            continue
        raw = v["input"].encode("utf-8", "surrogatepass") if "input" in v else bytes.fromhex(v["input_hex"])
        assert spec_oracle.verdict(raw) == {"ok": "ok"}.get(exp, exp), f.name
        n += 1
    assert n >= 60


def test_oracle_precedence_cases():
    dup_then_number = b'{"format":"text","subformat":"en","content":9007199254740993,"CONTENT":1}'
    assert spec_oracle.verdict(dup_then_number) == "AIRLOCK_CANON_INVALID"           # number is met first (P1)
    number_after_dup = b'{"a":{"x":1,"X":2},"b":9007199254740993,"format":"text","subformat":"en","content":"c"}'
    assert spec_oracle.verdict(number_after_dup) == "AIRLOCK_CANON_DUP"              # inner object closes first (P1)
    alias_vs_shape = b'{"format":"text","subformat":"en","content":"x","message_type":"a","messagetype":"b","submessages":[null]}'
    assert spec_oracle.verdict(alias_vs_shape) == "AIRLOCK_CANON_DUP"                # envelope before shape (P3 < P4)
    assert spec_oracle.verdict(b'{"a":1}\n{}') == "AIRLOCK_CANON_INVALID"


@needs_third_party
def test_disagreement_signatures_found(tmp_found):
    _, res = tmp_found
    assert res["signatures"] >= 20 and {"key_case", "dup_key", "lookalike_key"} <= set(res["classes"])
    assert len(res["interpretations"]) == 4


def test_oracle_can_disagree_with_a_broken_parser():
    dup = b'{"format":"text","subformat":"en","content":"a","CONTENT":"b"}'
    json.loads(dup)                                   # a last-wins parser accepts it; the oracle must not
    assert spec_oracle.verdict(dup) == "AIRLOCK_CANON_DUP"


@needs_third_party
def test_ratchet_is_one_way(tmp_found):
    d, _ = tmp_found
    assert ratchet.verify(d) == []
    files = sorted(d.glob("ncj/*.json"))
    assert files
    before = {f.name: f.read_bytes() for f in files}
    ncj_fuzz.run(500, seed=11, append=True, found_dir=d)          # same seed: nothing new, nothing rewritten
    assert {f.name: f.read_bytes() for f in d.glob("ncj/*.json")} == before
    files[0].write_text("{}", encoding="utf-8")                   # tampering is detected
    assert any(p.startswith("modified") for p in ratchet.verify(d))


def test_committed_found_vectors_replay():
    assert ratchet.verify(FOUND) == []
    schema = json.loads((ROOT / "spec/contracts/vector.schema.json").read_text())
    v = Draft202012Validator(schema)
    p = make_canon_parser()
    n = 0
    for f in sorted(FOUND.glob("ncj/*.json")):
        vec = json.loads(f.read_text(encoding="utf-8"))
        assert not list(v.iter_errors(vec)), f.name
        raw = vec["input"].encode() if "input" in vec else bytes.fromhex(vec["input_hex"])
        r = p.parse(raw)
        assert r.ok == (spec_oracle.verdict(raw) == "ok"), f.name
        exp = vec.get("airlock", {}).get("expect", {}).get("ncj")
        if exp:
            assert ("ok" if r.ok else r.code.value) == exp, f.name
        n += 1
    assert n >= 50


def test_llm_mutator_hook_is_inert():
    assert ratchet.propose_seeds([b'{"format":"text","subformat":"en","content":"x"}', "not-bytes"], "test") == 1
    assert len(ratchet.drain_seeds()) == 1 and ratchet.drain_seeds() == []
