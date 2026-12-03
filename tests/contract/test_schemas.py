"""Every contract schema is a valid 2020-12 schema; every example validates; the `where` grammar is closed."""
import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
THIRD_PARTY = Path(os.environ.get("AIRLOCK_THIRD_PARTY", "/Users/riad/Documents/SafeOSE/third_party"))
NLIPSY_CASES = THIRD_PARTY / "community" / "laktoosivaba__nlipsy" / "conformance" / "cases"


def test_schemas_self_validate(schemas):
    assert set(schemas) == {"vector.schema.json", "where.schema.json", "cassette.schema.json",
                            "effect-log.schema.json", "tool-annotation.schema.json"}
    for s in schemas.values():
        Draft202012Validator.check_schema(s)


@pytest.mark.parametrize("schema,name", [
    ("vector.schema.json", "vector-bundle.example.json"),
    ("cassette.schema.json", "cassette.example.json"),
    ("tool-annotation.schema.json", "tool-annotation.example.json"),
])
def test_example_validates(validator, example, schema, name):
    validator(schema).validate(example(name))


@pytest.mark.parametrize("where", [
    {"le": ["/amount", {"type": "Money", "value": "5000.00 EUR"}]},                       # S1
    {"set_eq": [{"union": ["/recipients/items", "/cc/items"]}, "click.counterparties"]},  # S4
    {"all": [{"ge": ["/n", {"type": "number", "value": 1}]},
             {"in": ["/perm", [{"type": "string", "value": "r"}]]},
             {"subset": ["/to/items", [{"type": "Recipient", "value": "a@b.example"}]]}]},
])
def test_where_accepts_grammar(validator, where):
    validator("where.schema.json").validate(where)


@pytest.mark.parametrize("where", [
    {"lt": ["/amount", {"type": "Money", "value": "1 EUR"}]},          # unknown operator
    {"le": ["/amount", {"type": "Money", "value": "1 EUR"}], "ge": ["/a", {"type": "number", "value": 0}]},
    {"le": ["amount", {"type": "Money", "value": "1 EUR"}]},           # not a JSON pointer
    {"le": ["/amount", "5000"]},                                       # untyped constant
    {"all": []},
    {"set_eq": ["/to/items", "click.vendor"]},                         # unknown set_ref
    {"all": [{"regex": ["/x", {"type": "string", "value": ".*"}]}]},
])
def test_where_rejects_outside_grammar(validator, where):
    assert not validator("where.schema.json").is_valid(where)


def test_bundle_rejects_unknown_where_operator(validator, example):
    v = example("vector-bundle.example.json")
    v["bundle"]["template"]["sinks"]["bank_transfer"]["where"] = {"lt": ["/amount", {"type": "number", "value": 1}]}
    assert not validator("vector.schema.json").is_valid(v)


def test_old_format_vector_still_loads(validator):
    validator("vector.schema.json").validate(
        {"title": "t", "wire": "json", "input": "{}", "expect": {"decode": "ok"}, "source": {}})


@pytest.mark.skipif(not NLIPSY_CASES.is_dir(), reason="third_party nlipsy corpus not present")
def test_nlipsy_corpus_loads_unchanged(validator):
    files = sorted(NLIPSY_CASES.rglob("*.json"))
    assert len(files) == 125
    v = validator("vector.schema.json")
    for f in files:
        v.validate(json.loads(f.read_text(encoding="utf-8")))
