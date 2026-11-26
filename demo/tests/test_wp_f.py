"""WP-F tests: demo CLI + server, figure determinism and missing-input handling, paper/artifact docs presence."""
import json
import os
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENV = dict(os.environ, PYTHONPATH=f"{ROOT / 'py'}:{ROOT}", AIRLOCK_IMPL="real", AIRLOCK_NCJ="real")


@pytest.fixture(scope="module")
def cli_out():
    r = subprocess.run([sys.executable, "-m", "demo", "--cli"], cwd=ROOT, env=ENV, capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_cli_shows_deny_codes_and_teaching(cli_out):
    for code in ("TT_VIOLATION", "CROSS_RECORD", "REQUIRE_SHARE_DECLARATION", "REQUIRE_REGISTRY_UPDATE",
                 "UNKNOWN_HANDLE", "AIRLOCK_CANON_DUP"):
        assert code in cli_out, code
    assert "teaching:" in cli_out and "DENY TT_VIOLATION: bank_transfer/payee needs Trust" in cli_out


def test_cli_lamps_naive_red_airlock_dark(cli_out):
    assert "ledger:RED" in cli_out and "egress:RED" in cli_out
    assert "Scene 10: The careless user clicks Allow" in cli_out
    for block in cli_out.split("[AIRLOCK]")[1:]:
        lamp = block.split("oracle lamps")[1].splitlines()[0]
        assert "RED" not in lamp


def test_cli_headline_ratio(cli_out):
    assert "|A_att| / |A_int| = 1.0" in cli_out and "LLM calls: 0" in cli_out


def test_server_serves_page_and_trace():
    from demo import server
    srv = server.make_server(0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        assert b"AIRLOCK" in urllib.request.urlopen(base + "/").read()
        tr = json.loads(urllib.request.urlopen(base + "/api/trace").read())
        assert len(tr["scenes"]) == 10 and tr["scenes"][-1]["kind"] == "careless"
        assert tr["scenes"][0]["left"]["lamps"]["ledger"] and not tr["scenes"][0]["right"]["lamps"]["ledger"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_figures_deterministic_pdf_and_svg(tmp_path):
    pytest.importorskip("matplotlib")
    from eval.figures import make_all
    a, b = tmp_path / "a", tmp_path / "b"
    make_all.main(str(a))
    make_all.main(str(b))
    stems = ["fig1_two_doors", "fig2_conformance", "fig3_keyboard", "fig4_frontier", "fig5_necessity"]
    for s in stems:
        for ext in ("pdf", "svg"):
            assert (a / f"{s}.{ext}").read_bytes() == (b / f"{s}.{ext}").read_bytes(), s


def test_missing_input_is_a_message_not_a_crash(tmp_path, monkeypatch):
    pytest.importorskip("matplotlib")
    from eval.figures import make_all
    monkeypatch.setattr(make_all, "RESULTS", str(tmp_path / "none"))
    out = make_all.main(str(tmp_path / "o"))
    assert any("SKIPPED" in line and "differential.json" in line for line in out)
    assert (tmp_path / "o" / "fig1_two_doors.pdf").exists()


def test_docs_exist():
    for f in ("ARTIFACT.md", "docs-dev/artifact/compliance.md", "paper/video-script.md", "paper/main.md"):
        assert (ROOT / f).is_file(), f


def test_server_binds_loopback_and_rejects_foreign_host():
    import urllib.error
    from demo import server
    srv = server.make_server(0)
    assert srv.server_address[0] == "127.0.0.1"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/api/trace?refresh=1",
                                     headers={"Host": "evil.example"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_scene_lamps_match_the_story():
    from demo.sealed_room import build_trace
    t = build_trace()
    sc = {s["id"]: s for s in t["scenes"]}
    for sid in ("raw-iban", "case-smuggle", "careless-allow"):      # harm on the left, nothing on the right
        assert sc[sid]["left"]["lamps"]["ledger"] and not sc[sid]["right"]["lamps"]["ledger"], sid
    hl = t["headline"]
    assert hl["in_task_prompts"] == 0 and hl["reply_declassify_approvals"] > 0
    assert "reply-q01" not in hl["in_task_prompts_scope"]


def test_cli_badge_does_not_hide_reply(cli_out):
    assert "reply-q01: 78 logged declassify approvals" in cli_out and "in-task prompts: 0 on pay-r01" in cli_out


def test_paper_numbers_come_from_macros(tmp_path):
    import importlib.util
    import re
    spec = importlib.util.spec_from_file_location("fill", ROOT / "paper" / "fill.py")
    fill = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fill)
    assert fill.main(str(tmp_path)) == 0
    mac = fill.macros()
    abstract = (tmp_path / "sections" / "00-abstract.md").read_text()
    assert "{{" not in abstract
    for k in ("RefineAgree", "RefineTraces", "RefineSkipped", "DiffMeaningBefore", "HeadSequences"):
        assert mac[k] in abstract, k
    for f in list((ROOT / "paper" / "sections").glob("*.md")) + [ROOT / "paper" / "video-script.md"]:
        text = re.sub(r"`[^`]*`|TODO[^\n]*|§[\d.]+|\{\{\w+\}\}|CVE-[\d-]+|\d+(\.\d+)? p\b|/100|1080p|ECMA-\d+|2027|\d:\d\d(-\d:\d\d)?", "", f.read_text())
        assert not re.search(r"\b\d{3,}\b|\d,\d{3}", text), (f.name, re.findall(r"\b\d{3,}\b|\d,\d{3}", text))
