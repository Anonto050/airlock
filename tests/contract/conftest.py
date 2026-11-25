import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "spec" / "contracts"
EXAMPLES = CONTRACTS / "examples"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def schemas():
    return {p.name: load(p) for p in CONTRACTS.glob("*.schema.json")}


@pytest.fixture(scope="session")
def validator(schemas):
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s)) for s in schemas.values())

    def make(name):
        return Draft202012Validator(schemas[name], registry=registry)
    return make


@pytest.fixture
def example():
    return lambda name: load(EXAMPLES / name)
