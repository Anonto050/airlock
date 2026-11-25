"""Smoke tests for the differential harness (A6) and the CLI live mode (A7)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from airlock_conform import adapters as ad
from airlock_conform.cli import badge, live, main
from airlock_conform.differential import Case, load_corpus, report, run

SMUGGLE = (b'{"Format":"text","Subformat":"english","Content":"x",'
           b'"format":"binary","subformat":"q","content":"evil"}')


def test_corpus_loads_nlipsy_and_public():
    cases = load_corpus()
    srcs = {c.source for c in cases}
    assert {"nlipsy", "public-ncj", "public-bundle"} <= srcs
    assert sum(c.source == "nlipsy" for c in cases) >= 80


def test_adapters_read_the_ground_truth_smuggle_differently():
    a = ad.AnnexA()
    o = ad.OfficialSDK()
    if not (a.available and o.available):
        pytest.skip("third_party or pydantic not available")
    va, vo = a.interpret(SMUGGLE), o.interpret(SMUGGLE)
    assert va.accept and vo.accept and va.meaning != vo.meaning
    assert vo.meaning["content"] == "evil" and va.meaning["content"] == "x"
    assert not ad.NCJ().interpret(SMUGGLE).accept


def test_ncj_removes_every_meaning_disagreement():
    rep = report(run(load_corpus()))
    assert rep["edge"]["expectation_mismatches"] == []
    assert rep["after"]["cases_with_meaning_disagreement"] == 0
    names = rep["interpretations"]
    if {"official", "annex_a"} <= set(names):
        assert rep["before"]["cases_with_meaning_disagreement"] > 0
        assert rep["before"]["pairs"]["annex_a|official"]["meaning"] >= 1


def test_course_and_official_coexist():
    o, c = ad.OfficialSDK(), ad.CourseSDK()
    if not (o.available and c.available):
        pytest.skip("SDK models not loadable")
    assert o.mod.__name__ != c.mod.__name__
    raw = b'{"format":"text","subformat":"en","content":"hi","messagetype":"Control"}'
    assert o.interpret(raw).accept and c.interpret(raw).accept


class _Echo(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        try:
            d = json.loads(body)
            ok = isinstance(d, dict) and "format" in d
        except ValueError:
            ok = False
        self.send_response(200 if ok else 400)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


@pytest.fixture
def echo_url():
    srv = HTTPServer(("127.0.0.1", 0), _Echo)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}/nlip"
    srv.shutdown()


def test_live_mode_against_stdlib_echo(echo_url, tmp_path):
    cases = [Case("dup", b'{"format":"text","format":"x","subformat":"en","content":"y"}', "t", "AIRLOCK_CANON_DUP"),
             Case("ok", b'{"format":"text","subformat":"en","content":"y"}', "t", "ok")]
    raw = live(echo_url, cases, via_edge=False)
    assert raw["conforming"] == 1 and raw["unreachable"] == 0          # the echo accepts a duplicate-key message
    edged = live(echo_url, cases, via_edge=True)
    assert edged["conforming"] == 2 and edged["rows"][0]["status"] is None
    assert "<svg" in badge("airlock-conform", "2/2", True)


def test_cli_diff_writes_json(tmp_path):
    out = tmp_path / "d.json"
    assert main(["diff", "--out", str(out)]) == 0
    rep = json.loads(out.read_text())
    assert rep["after"]["cases_with_meaning_disagreement"] == 0 and "pairs" in rep["before"]
