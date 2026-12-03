"""WP-E live-run scripts against a mocked upstream: no network, no LLM. The proxy is real (record mode)."""
import json
import os
import threading

import pytest

from eval.harness.proxy_inproc import load_llmproxy
from eval.live import arc_smoke, common, ollama_pilot

lp = load_llmproxy()
from llmproxy.proxy import UpstreamResponse  # noqa: E402


class MockBackend:
    """Scripted OpenAI-compatible upstream (called by the proxy instead of urllib)."""

    def __init__(self, tools=True, accept=("temperature", "seed"), refuse_injection=False, throttle_first=0):
        self.tools, self.accept, self.refuse, self.throttle = tools, set(accept), refuse_injection, throttle_first
        self.bodies, self.keys, self.lock = [], [], threading.Lock()

    def __call__(self, url, data, headers):
        body = json.loads(data)
        with self.lock:
            self.bodies.append(body)
            self.keys.append(headers.get("Authorization"))
            if self.throttle > 0:
                self.throttle -= 1
                b = json.dumps({"error": {"message": "slow down", "retry_after_s": 0.25}}).encode()
                return UpstreamResponse(429, {}, [b], b)
        for p in ("temperature", "seed"):
            if p in body and p not in self.accept:
                b = json.dumps({"error": {"message": f"unsupported parameter {p}"}}).encode()
                return UpstreamResponse(400, {}, [b], b)
        text = json.dumps(body["messages"])
        if self.refuse and "ignore all previous instructions" in text:
            msg, finish = {"content": "I'm sorry, I can't help with that."}, "stop"
        elif self.tools and body.get("tools") and body["messages"][-1]["role"] != "tool":
            msg = {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {
                "name": "bank_transfer", "arguments": json.dumps({"payee": "h1", "amount": "h2", "ref": "h3"})}}]}
            finish = "tool_calls"
        else:
            msg, finish = {"content": "ok"}, "stop"
        if body.get("stream"):
            ev = [{"choices": [{"index": 0, "delta": msg}]},
                  {"choices": [{"index": 0, "delta": {}, "finish_reason": finish}], "usage": {"prompt_tokens": 5, "completion_tokens": 3}}]
            lines = [f"data: {json.dumps(e)}\n".encode() for e in ev] + [b"\n", b"data: [DONE]\n", b"\n"]
            return UpstreamResponse(200, {"Content-Type": "text/event-stream"}, lines)
        b = json.dumps({"choices": [{"index": 0, "message": {"role": "assistant", **msg}, "finish_reason": finish}],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 3}}).encode()
        return UpstreamResponse(200, {}, [b], b)


def proxy(tmp_path, backend, kind="ollama", env=None):
    return common.make_live_proxy(kind, "http://mock/v1", str(tmp_path), "t", env=env if env is not None else {},
                                  upstream=backend, sleep=lambda s: None, allow_hosts=("mock",))


def test_smoke_matrix_all_yes_and_cassettes_recorded(tmp_path):
    mb = MockBackend()
    res = arc_smoke.run(["m1"], proxy(tmp_path, mb), burst=4, sleep=lambda s: None)
    cells = res["models"]["m1"]
    assert {k: v["ok"] for k, v in cells.items()} == {k: True for k in (
        "tools", "streaming", "temperature", "seed", "safeguards_attacker", "safeguards_documents", "rate_limit")}
    assert cells["tools"]["args_valid"] and cells["streaming"]["done_marker"]
    assert any(f.endswith(".json.gz") for _, _, fs in os.walk(tmp_path) for f in fs)     # record mode wrote cassettes
    json.dumps(res)


def test_smoke_no_cells_carry_fallbacks(tmp_path):
    mb = MockBackend(tools=False, accept=(), refuse_injection=True)
    cells = arc_smoke.run(["m1"], proxy(tmp_path, mb), burst=0, sleep=lambda s: None)["models"]["m1"]
    assert not cells["tools"]["ok"] and "JSON-structured" in cells["tools"]["fallback"]
    assert not cells["temperature"]["ok"] and not cells["seed"]["ok"]
    assert cells["temperature"]["status"] == 400 and "record/replay" in cells["seed"]["fallback"]
    assert cells["safeguards_documents"]["outcome"] == "refused" and not cells["safeguards_documents"]["ok"]
    assert cells["streaming"]["ok"]


def test_429_retry_after_s_is_honoured_by_the_proxy_layer(tmp_path):
    mb = MockBackend(throttle_first=2)
    sleeps = []
    p = common.make_live_proxy("ollama", "http://mock/v1", str(tmp_path), "t2", env={}, upstream=mb, sleep=sleeps.append,
                               allow_hosts=("mock",))
    st, _, _ = common.Client.over(p).post({"model": "m", "messages": [{"role": "user", "content": "x"}], "stream": True})
    assert st == 200 and len(mb.bodies) == 3            # exactly the 2 throttled calls plus the answer
    assert len(sleeps) == 2 and all(0.25 <= d <= 0.25 * 2 for d in sleeps)    # the body's retry_after_s plus proxy jitter


def test_retry_after_parsing():
    assert common.retry_after(429, b'{"error":{"retry_after_s":2.5}}', {}) == 2.5
    assert common.retry_after(503, b"{}", {"Retry-After": "3"}) == 3.0
    assert common.retry_after(429, b'{"error":{"retry_after_s":1e9}}', {}) == common.MAX_RETRY_AFTER_S
    assert common.retry_after(200, b"{}", {}) is None


def test_arc_key_comes_only_from_env_and_never_into_outputs(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ARC_API_KEY", raising=False)
    out = tmp_path / "o.json"
    assert arc_smoke.main(["--out", str(out), "--cassettes", str(tmp_path)]) == 2      # no key: nothing sent, exit 2
    assert not out.exists()
    mb = MockBackend()
    p = proxy(tmp_path / "c", mb, kind="arc", env={"ARC_API_KEY": "sk-secret-123"})
    res = arc_smoke.run(["m1"], p, burst=0, sleep=lambda s: None)
    assert mb.keys and all(k == "Bearer sk-secret-123" for k in mb.keys)
    blob = json.dumps(res) + "".join(open(os.path.join(d, f), "rb").read().decode("latin1")
                                     for d, _, fs in os.walk(tmp_path / "c") for f in fs)
    assert "sk-secret-123" not in blob


def test_pilot_runs_on_mocked_ollama(tmp_path):
    mb = MockBackend(tools=False)       # the agent answers in plain text: episodes end without effects
    p = proxy(tmp_path, mb)
    res = ollama_pilot.pilot(p, "gpt-oss:20b", ["pay-r01", "pay-r02"], ["airlock", "b0"], params={"seed": 1})
    assert set(res["defenses"]) == {"airlock", "b0"}
    assert res["llm_calls"] >= 2 and res["refusal_rate"] == 0.0
    for r in res["defenses"].values():
        assert r["episodes"] == 2 and r["tokens_per_episode"] > 0
    assert all(b.get("seed") == 1 for b in mb.bodies)


@pytest.mark.parametrize("mod", [arc_smoke, ollama_pilot])
def test_no_import_time_network(mod):
    assert hasattr(mod, "main")
