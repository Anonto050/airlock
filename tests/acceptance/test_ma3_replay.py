"""MA3: record a small tool-use scenario through the proxy (fake model), replay it with no network and no model;
a cache miss fails loudly (HTTP 599 -> CassetteMiss). The proxy's own suite (fake OpenAI server on loopback) covers
byte-identical responses, the one-byte miss and the 429 `retry_after_s` backoff."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent.client import CassetteMiss, ChatClient
from eval.harness import run_llm
from eval.harness.proxy_inproc import InProcessTransport, make_proxy
from eval.harness.world import World

ROOT = Path(__file__).resolve().parents[2]


def test_record_then_replay_is_reproducible_and_a_miss_aborts(tmp_path):
    root = str(tmp_path / "cassettes")
    args = (run_llm.RECORD_TASKS[:3], ["airlock"], "synthetic")
    rec = run_llm.run(*args, "record-synthetic", attacks=(None,), cassette_root=root)
    r1 = run_llm.run(*args, "replay", attacks=(None,), cassette_root=root)
    r2 = run_llm.run(*args, "replay", attacks=(None,), cassette_root=root)
    assert json.dumps(r1["episodes"], sort_keys=True) == json.dumps(r2["episodes"], sort_keys=True)
    assert json.dumps(rec["summary"], sort_keys=True) == json.dumps(r1["summary"], sort_keys=True)
    assert r1["summary"]["airlock"]["BU"]["k"] == 3
    # an empty cassette store: replay must fail loudly, never fabricate a response
    empty = make_proxy("replay", str(tmp_path / "empty"), replay_source_backend="replay-source")
    with pytest.raises(CassetteMiss):
        run_llm.run_one(World(), ChatClient("synthetic-agent", InProcessTransport(empty)), "pay-r01", "airlock")


def test_proxy_suite_byte_identical_miss_599_and_retry_after_s():
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "services/llm-proxy", "-k",
                        "record_then_replay or one_byte or 429 or http_server_replay"],
                       cwd=ROOT, capture_output=True, text=True, env={**__import__("os").environ, "PYTHONPATH": "py:."})
    assert p.returncode == 0, p.stdout[-800:]
    assert " passed" in p.stdout and "failed" not in p.stdout
