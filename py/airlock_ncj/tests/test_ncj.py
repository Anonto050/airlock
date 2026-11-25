"""NCJ unit + property tests (A1): N1 I-JSON, keys, duplicates, limits, $ref; N2 JCS; N3 digests; C1."""
import asyncio
import hashlib
import json

import pytest
from hypothesis import given, settings, strategies as st

from airlock.api import CanonParser, DenyCode
from airlock_ncj import Limits, ascii_lower, Parser, digest, es_number, jcs, make_canon_parser, order_digest
from airlock_ncj.asgi import NCJMiddleware

P = make_canon_parser()
DUP, INV = DenyCode.AIRLOCK_CANON_DUP, DenyCode.AIRLOCK_CANON_INVALID


def code(raw):
    r = P.parse(raw if isinstance(raw, bytes) else raw.encode())
    return "ok" if r.ok else r.code


def test_protocol():
    assert isinstance(P, CanonParser)


@pytest.mark.parametrize("raw,want", [
    ('{"format":"text","subformat":"en","content":"x"}', "ok"),
    ('{"format":"text","format":"text"}', DUP),
    ('{"format":"text","Format":"text"}', DUP),
    ('{"content":{"approved":false,"approved":true}}', DUP),
    ('{"content":{"iban":"A","IBAN":"B"}}', DUP),
    ('{"messagetype":"control","message_type":"control"}', DUP),
    ('{"submessages":[{"Content":"a","content":"b"}]}', DUP),
    ('{"a":NaN}', INV), ('{"a":Infinity}', INV), ('{"a":-Infinity}', INV),
    ('{"a":"\\ud800"}', INV), ('{"a":"\\udc00x"}', INV),
    ('{"a":9007199254740992}', INV), ('{"a":-9007199254740992}', INV),
    ('{"a":9007199254740991}', "ok"), ('{"a":1e400}', INV), ('{"a":9007199254740993.0}', INV),
    ('{"a":1e300}', "ok"),
    ('[1,2]', INV), ('"x"', INV), ('{"a":', INV), ('', INV), ('{"a":1}x', INV),
    ('{"$ref":"https://evil.example/s.json"}', INV), ('{"c":{"$REF":"http://x"}}', INV),
    ('{"c":{"$ref":"#/defs/a"}}', "ok"),
    ('{"submessages":{}}', INV), ('{"submessages":[1]}', INV), ('{"submessages":null}', "ok"),
])
def test_n1_verdicts(raw, want):
    assert code(raw) == want


def test_bom_and_non_utf8():
    assert code(b'\xef\xbb\xbf{"a":1}') == INV
    assert code(b'{"a":"\xff"}') == INV
    assert code(b'{"a":"\xed\xa0\x80"}') == INV            # UTF-8-encoded surrogate


def test_limits():
    assert code("[" * 1 + "]") == INV
    deep_ok = '{"c":' + "[" * 30 + "]" * 30 + "}"
    deep_bad = '{"c":' + "[" * 32 + "]" * 32 + "}"
    assert code(deep_ok) == "ok" and code(deep_bad) == INV
    assert code('{"c":' + "[" * 100000 + "]" * 100000 + "}") == INV
    subs = json.dumps({"format": "text", "subformat": "en", "content": "",
                       "submessages": [{"format": "text", "subformat": "en", "content": ""}] * 257})
    assert code(subs) == INV
    assert Parser(Limits(max_bytes=10)).parse(b'{"aaaaaaaaaa":1}').code == INV


def test_n2_lowercase_envelope_and_jcs():
    r = P.parse(b'{"Format":"TEXT","SubFormat":"English","Content":{"B":1,"a":2},"MessageType":"CONTROL",'
                b'"Submessages":[{"Label":"AIRLOCK:Part/P2","FORMAT":"Structured","Subformat":"json","Content":"x"}]}')
    assert r.ok
    assert r.canonical == (b'{"content":{"B":1,"a":2},"format":"text","messagetype":"control","subformat":"English",'
                           b'"submessages":[{"content":"x","format":"structured","label":"airlock:part/p2",'
                           b'"subformat":"json"}]}')
    again = P.parse(r.canonical)
    assert again.value == r.value and again.canonical == r.canonical
    # message_type alias collapses to messagetype; other labels keep their casing
    r2 = P.parse(b'{"Message_Type":"Request","label":"Role","format":"text","subformat":"x","content":""}')
    assert r2.value["messagetype"] == "Request" and r2.value["label"] == "Role"


@pytest.mark.parametrize("x,s", [(0.0, "0"), (-0.0, "0"), (1.0, "1"), (100.0, "100"), (1.5, "1.5"),
                                 (0.001, "0.001"), (1e-7, "1e-7"), (1e21, "1e+21"), (1e20, "100000000000000000000"),
                                 (123e-20, "1.23e-18"), (5e-324, "5e-324"), (-1.7976931348623157e308,
                                 "-1.7976931348623157e+308"), (0.1 + 0.2, "0.30000000000000004")])
def test_es_number(x, s):
    assert es_number(x) == s


def test_jcs_rfc8785_examples():
    assert jcs({"b": 1, "a": [True, None, "é\n\u2028"]}) == '{"a":[true,null,"é\\n\u2028"],"b":1}'.encode()
    # sort by UTF-16 code units: U+10000 (D800 DC00) sorts before U+FFFF? no: D800 < FFFF
    assert jcs({"\uffff": 1, "\U00010000": 2}) == '{"\U00010000":2,"\uffff":1}'.encode()
    assert jcs("\u001f\u007f") == b'"\\u001f\x7f"'


def test_n3_digest():
    assert digest("abc") == "sha256:" + hashlib.sha256(b"abc").hexdigest()
    assert digest({"b": 1, "a": 2}) == "sha256:" + hashlib.sha256(b'{"a":2,"b":1}').hexdigest()
    assert P.digest([1]) == "sha256:" + hashlib.sha256(b"[1]").hexdigest()
    assert order_digest([(3, "AIRLOCK:part/p3", "d3"), (2, "airlock:part/p2", "d2")]) == \
        "sha256:" + hashlib.sha256(b'[[2,"airlock:part/p2","d2"],[3,"airlock:part/p3","d3"]]').hexdigest()


# ---- properties (C1) --------------------------------------------------------------------------
json_scalars = st.none() | st.booleans() | st.integers(-(2**53) + 1, 2**53 - 1) | \
    st.floats(allow_nan=False, allow_infinity=False).filter(lambda f: not (f == int(f) and abs(f) > 2**53 - 1)) | \
    st.text(st.characters(exclude_categories=("Cs",)))
# keys that N1(5) refuses ($ref with a non-local value) and case variants of one another are excluded, so every
# generated value is acceptable NCJ input (C1 is about accepted messages); refusals are tested separately
content_keys = st.text(max_size=5).filter(lambda k: ascii_lower(k) != "$ref")
json_values = st.recursive(json_scalars, lambda c: st.lists(c, max_size=4) | st.dictionaries(content_keys, c, max_size=4).filter(
    lambda d: len({ascii_lower(k) for k in d}) == len(d)), max_leaves=20)
casing = st.sampled_from([str.lower, str.upper, str.title])


@st.composite
def messages(draw):
    f = draw(casing)
    msg = {f("format"): draw(st.sampled_from(["text", "TEXT", "Structured"])), f("subformat"): draw(st.text(max_size=5)),
           f("content"): draw(json_values)}
    if draw(st.booleans()):
        g = draw(casing)
        msg[f("submessages")] = [{g("format"): "text", g("subformat"): "en", g("content"): draw(json_values),
                                  g("label"): draw(st.sampled_from(["AIRLOCK:part/p1", "role"]))}
                                 for _ in range(draw(st.integers(1, 3)))]
    return msg


@settings(max_examples=300, deadline=None)
@given(messages(), st.booleans())
def test_parse_ser_parse_is_parse(msg, indent):
    raw = json.dumps(msg, indent=2 if indent else None, ensure_ascii=indent).encode()
    r = P.parse(raw)
    assert r.ok, r.detail
    r2 = P.parse(r.canonical)
    assert r2.ok and r2.value == r.value and r2.canonical == r.canonical
    assert all(k == k.lower() for k in r.value)


@settings(max_examples=200, deadline=None)
@given(messages(), st.data())
def test_injected_case_variant_duplicate_rejected(msg, data):
    keys = list(msg)
    k = data.draw(st.sampled_from(keys))
    variant = k.swapcase() if k.swapcase() != k else k.upper() + ""
    if variant == k:
        return
    body = json.dumps(msg)[:-1] + ", " + json.dumps(variant) + ": 0}"
    assert P.parse(body.encode()).code is DUP


@settings(max_examples=200, deadline=None)
@given(json_values)
def test_jcs_matches_json_loads_roundtrip(v):
    assert json.loads(jcs(v)) == v


def test_asgi_middleware():
    seen = {}

    async def app(scope, receive, send):
        seen["body"] = (await receive())["body"]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    def run(body):
        out = []

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(m):
            out.append(m)
        asyncio.run(NCJMiddleware(app)({"type": "http", "method": "POST", "path": "/nlip", "headers": []},
                                       receive, send))
        return out
    out = run(b'{"Format":"text","format":"x"}')
    assert out[0]["status"] == 422 and json.loads(out[1]["body"])["code"] == "AIRLOCK_CANON_DUP"
    out = run(b'{"Format":"text", "Subformat":"en","Content":"hi"}')
    assert out[0]["status"] == 200 and seen["body"] == b'{"content":"hi","format":"text","subformat":"en"}'
