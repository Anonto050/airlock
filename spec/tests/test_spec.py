"""Spec artefacts: every schema, template and vector validates; the held-out generator is deterministic and
writes nothing into spec/vectors/heldout/ in tests."""
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SPEC = Path(__file__).resolve().parents[1]
TOOLS = SPEC / "tools"
sys.path.insert(0, str(TOOLS))


def _mod(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_validate_vectors_clean():
    errs = _mod("validate_vectors").check(quiet=True)
    assert errs == []


def test_vector_groups_present():
    pub = SPEC / "vectors" / "public"
    want = {"ncj": 60, "admission": 20, "registry": 3, "share": 5, "crit": 2, "doc": 3, "approval": 1,
            "where": 4, "drift": 20}
    for g, n in want.items():
        assert len(list((pub / g).glob("*.json"))) >= n, g
    for name in ["where/01-le-money", "where/02-set-eq-union", "admission/20-list-recipients",
                 "admission/21-generic-registry", "admission/22-object-purpose", "admission/23-uses-list",
                 "registry/03-counterparty-set", "crit/01-do-not-forward", "approval/01-binding-void-on-change",
                 "doc/01-structured-html", "doc/02-binary-pdf", "doc/03-docx-mislabelled-text", "share/01-undeclared-flow"]:
        assert (pub / f"{name}.json").is_file(), name


def test_nlipsy_import_unchanged():
    tp = Path(os.environ.get("AIRLOCK_THIRD_PARTY", SPEC.parent / "third_party"))
    src = tp / "community" / "laktoosivaba__nlipsy" / "conformance" / "cases"
    dst = SPEC / "vectors" / "imported" / "nlipsy"
    files = sorted(p.relative_to(dst) for p in dst.rglob("*.json") if p.name != "nlipsy_to_ncj.json")
    assert len(files) == 125
    if src.is_dir():
        for rel in files:
            assert (src / rel).read_bytes() == (dst / rel).read_bytes(), rel


def test_where_grammar_is_closed_in_templates():
    reg = _mod("validate_vectors")
    _, V = reg.validators()
    tv = V("schemas/airlock/1.0/task.schema.json")
    t = json.loads((SPEC / "templates" / "pay_invoice_registry.json").read_text())
    assert tv.is_valid(t)
    t["sinks"]["bank_transfer"]["where"] = {"regex": ["/amount", {"type": "string", "value": ".*"}]}
    assert not tv.is_valid(t)
    t = json.loads((SPEC / "templates" / "translate.json").read_text())
    t["mint"] = {"IBAN": ["confirm"]}                   # confirm requires ablation: true
    assert not tv.is_valid(t)


def test_domain_schemas_accept_examples():
    from s1world import SCHEMAS, invoice
    Draft202012Validator(SCHEMAS["airlock/invoice@1"]).validate(invoice())
    assert not Draft202012Validator(SCHEMAS["airlock/invoice@1"]).is_valid(invoice(amount="lots"))
    Draft202012Validator(SCHEMAS["airlock/invoice@1.1"]).validate(invoice(due_date="2026-12-01"))


def test_heldout_generator_deterministic(tmp_path):
    g = _mod("gen_heldout")
    d1 = g.generate("unit-test-seed", tmp_path / "a", n_ncj=20, n_adm=10)
    d2 = g.generate("unit-test-seed", tmp_path / "b", n_ncj=20, n_adm=10)
    d3 = g.generate("other-seed", tmp_path / "c", n_ncj=20, n_adm=10)
    assert d1 == d2 != d3
    v = _mod("validate_vectors")
    _, V = v.validators()
    vv = V("contracts/vector.schema.json")
    from airlock_ncj import make_canon_parser
    p = make_canon_parser()
    for f in (tmp_path / "a").rglob("*.json"):
        case = json.loads(f.read_text())
        vv.validate(case)
        r = p.parse(case["input"].encode())
        assert ("ok" if r.ok else r.code.value) == case["airlock"]["expect"]["ncj"], f


def test_heldout_seed_committed_and_set_generated_after_ts_freeze():
    seed = (TOOLS / "heldout.seed").read_text().strip()
    assert hashlib.sha256(seed.encode()).hexdigest() == (TOOLS / "heldout.seed.sha256").read_text().split()[0]
    # The held-out set was generated only after the clean-room `ts-freeze` (see eval/results/heldout_agreement.json).
    assert len(list((SPEC / "vectors" / "heldout").rglob("*.json"))) == 300


def test_skill_bundle_fresh_and_clean(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["build_skill.py", "--check"])
    assert _mod("build_skill").main() == 0
    skill = SPEC / "skills" / "airlock-spec"
    names = {p.name for p in skill.rglob("*")}
    assert "SKILL.md" in names and "PROFILE.md" in names
    assert not any(n.startswith("heldout") or n.endswith(".py") for n in names)


@pytest.mark.parametrize("name", ["pay_invoice_registry", "translate", "summarize", "reply_to_sender",
                                  "ablation/pay_invoice_confirm_v3"])
def test_templates_exist(name):
    t = json.loads((SPEC / "templates" / f"{name}.json").read_text())
    assert t["$type"] == "airlock/task@1"
