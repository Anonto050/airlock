"""NCJ differential fuzzer: NCJ never disagrees with the frozen spec oracle on accept/reject; findings ratchet one way."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from airlock_ncj import make_canon_parser
from eval.fuzz import ncj_fuzz, ratchet, spec_oracle

ROOT = Path(__file__).resolve().parents[2]
FOUND = ROOT / "eval" / "fuzz" / "found"


@pytest.fixture(scope="module")
def tmp_found(tmp_path_factory):
    d = tmp_path_factory.mktemp("found")
    res = ncj_fuzz.run(500, seed=11, append=True, found_dir=d)
    return d, res


def test_ncj_agrees_with_spec_oracle_on_accept_reject(tmp_found):
    _, res = tmp_found
    assert res["inputs"] > 400
    assert res["ncj_vs_oracle_accept_mismatches"] == 0, res["ncj_bugs"]


def test_disagreement_signatures_found(tmp_found):
    _, res = tmp_found
    assert res["signatures"] >= 20 and {"key_case", "dup_key", "lookalike_key"} <= set(res["classes"])
    assert len(res["interpretations"]) == 4


def test_oracle_can_disagree_with_a_broken_parser():
    dup = b'{"format":"text","subformat":"en","content":"a","CONTENT":"b"}'
    json.loads(dup)                                   # a last-wins parser accepts it; the oracle must not
    assert spec_oracle.verdict(dup) == "AIRLOCK_CANON_DUP"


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
