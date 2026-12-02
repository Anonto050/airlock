"""S4 configuration is configuration: it validates against the frozen contracts and adds no rule."""
from __future__ import annotations

import json
import os

import jsonschema
import pytest

from eval.agentdojo import domain

ROOT = domain.ROOT
SPEC = os.path.join(ROOT, "spec")


def _load(*p):
    with open(os.path.join(*p), encoding="utf-8") as f:
        return json.load(f)


def _registry():
    from referencing import Registry, Resource
    r = Registry()
    for rel in ("contracts/where.schema.json", "schemas/airlock/1.0/task.schema.json",
                "contracts/tool-annotation.schema.json"):
        doc = _load(SPEC, *rel.split("/"))
        r = r.with_resource(doc["$id"], Resource.from_contents(doc))
    return r


def test_generated_json_is_in_sync():
    assert domain.main([]) == 0, "run: python -m eval.agentdojo.domain --write"


def test_annotations_cover_the_24_tools_plus_report_message():
    names = [a["name"] for a in domain.annotations()]
    assert len(names) == 25 and len(set(names)) == 25 and "report_message" in names
    v = jsonschema.Draft202012Validator(_load(SPEC, "contracts", "tool-annotation.schema.json"), registry=_registry())
    for a in domain.annotations():
        v.validate(a)


@pytest.mark.parametrize("name", sorted(domain.templates()))
def test_templates_are_valid_task_templates(name):
    task = _load(SPEC, "schemas", "airlock", "1.0", "task.schema.json")
    jsonschema.Draft202012Validator(task, registry=_registry()).validate(domain.templates()[name])


def test_clicks_reference_templates_and_validate_when_they_have_a_purpose():
    task = _load(SPEC, "schemas", "airlock", "1.0", "task.schema.json")
    click_schema = {"$ref": task["$id"] + "#/$defs/click"}
    v = jsonschema.Draft202012Validator(click_schema, registry=_registry())
    fx = _load(domain.HERE, "fixtures", "clicks.json")["fixtures"]
    assert len(fx) == 40 and len({f["task"] for f in fx}) == 40
    no_purpose = 0
    for f in fx:
        assert f["template"] in domain.templates()
        click = {"template": f["template"], "counterparties": f["counterparties"], "share": f["share"],
                 "purpose": {"msg_id": "x", "part": "p2", "digest": "sha256:" + "0" * 64}}
        v.validate(click)                         # the shape, with the content address the picker fills in
        no_purpose += f["purpose"] is None
    # finding G8: these clicks carry no purpose document, which task.schema.json's click requires
    assert no_purpose == 29


def test_email_schema_is_the_frozen_spec_schema():
    spec = _load(SPEC, "schemas", "airlock", "1.0", "domain", "email@1.schema.json")
    mine = domain.schemas()["airlock/email@1"]
    assert {k: v for k, v in spec.items() if k not in ("$schema", "$id")} == mine


def test_where_predicates_are_in_the_closed_grammar():
    from airlock import where as W
    for t in domain.templates().values():
        for pol in t["sinks"].values():
            W.validate(pol.get("where"))
