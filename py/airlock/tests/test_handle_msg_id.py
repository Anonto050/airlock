"""WP-E: HandleView.msg_id is additive and optional; set for record handles, None for click literals."""
import dataclasses

from airlock.api import HandleView

from .conftest import Env


def test_msg_id_field_is_additive_and_optional():
    fields = [f.name for f in dataclasses.fields(HandleView)]
    assert fields[-1] == "msg_id" and fields.index("ref") < fields.index("msg_id")
    h = HandleView("h1", "Cand", "IBAN", "x", "o", ())          # old positional construction still works
    assert h.msg_id is None and h.ref is None


def test_gateway_exposes_msg_id():
    e = Env()
    e.ingest()
    views = e.gw.handles(e.task)
    recs = [v for v in views if v.ref and v.ref.startswith("/p")]
    assert recs and all(v.msg_id for v in recs)
    assert {v.msg_id for v in recs} == {"m-7f3a"}
    assert all(v.msg_id is None for v in views if v.ref is None or v.ref.startswith("/click"))
