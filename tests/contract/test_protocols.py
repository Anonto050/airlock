"""The stubs satisfy the api.py protocols; api.py and the schemas agree on enums."""
import dataclasses

from airlock import _impl, _stubs, api


def test_stubs_satisfy_protocols():
    assert isinstance(_stubs.StubGateway(), api.Gateway)
    assert isinstance(_stubs.StubTools(), api.Tools)
    assert isinstance(_stubs.StubCanonParser(), api.CanonParser)
    assert isinstance(_stubs.StubDoorUser(), api.DoorUser)


def test_impl_selector_defaults_to_stubs(monkeypatch):
    monkeypatch.delenv("AIRLOCK_IMPL", raising=False)
    monkeypatch.delenv("AIRLOCK_NCJ", raising=False)
    assert isinstance(_impl.make_gateway(), _stubs.StubGateway)
    assert isinstance(_impl.make_tools(), _stubs.StubTools)
    assert isinstance(_impl.make_canon_parser(), _stubs.StubCanonParser)


def test_impl_selector_rejects_unknown_mode(monkeypatch):
    monkeypatch.setenv("AIRLOCK_IMPL", "fake")
    try:
        _impl.make_tools()
    except ValueError:
        return
    raise AssertionError("unknown AIRLOCK_IMPL accepted")


def test_contract_surface_is_frozen():
    assert api.API_VERSION == "1.0"
    assert api.EFFECT_ORDER == ("none", "read", "write_local", "persist", "egress", "irreversible")
    gw = {n for n in dir(api.Gateway) if not n.startswith("_")}
    assert gw == {"start_task", "ingest_nlip", "ingest_tool_output", "handles", "mint", "call",
                  "context_label", "set_door_user"}
    assert [f.name for f in dataclasses.fields(api.Decision)] == [
        "admitted", "code", "message", "signature", "door_events", "approval_token", "seq"]
    assert len(api.DenyCode) == 20


def test_deny_codes_match_schemas(schemas):
    codes = {c.value for c in api.DenyCode}
    assert set(schemas["vector.schema.json"]["$defs"]["deny_code"]["enum"]) == codes
    row = schemas["effect-log.schema.json"]["$defs"]["decision_row"]
    assert set(row["properties"]["code"]["oneOf"][1]["enum"]) == codes


def test_effect_enum_matches_schemas(schemas):
    assert schemas["tool-annotation.schema.json"]["properties"]["x-nlip-effect"]["enum"] == list(api.EFFECT_ORDER)


def test_canon_stub_rejects_duplicates():
    p = _stubs.StubCanonParser()
    assert p.parse(b'{"a":1,"a":2}').code is api.DenyCode.AIRLOCK_CANON_DUP
    assert p.parse(b'{"a":').code is api.DenyCode.AIRLOCK_CANON_INVALID
    ok = p.parse(b'{"b": 1, "a": "x"}')
    assert ok.ok and ok.canonical == b'{"a":"x","b":1}'
    assert p.digest({"a": 1}).startswith("sha256:") and len(p.digest({"a": 1})) == 71
