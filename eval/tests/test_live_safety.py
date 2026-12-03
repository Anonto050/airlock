"""WP-E live scripts: host allowlist, retry_after_s sanitising, one retry layer, error-text scrubbing (WP-D review item 5).
Mocked upstream only; no network."""
import json
import math

import pytest

from eval.live import arc_smoke, common, ollama_pilot

from .test_live_scripts import MockBackend


def test_arc_base_url_elsewhere_is_refused_unless_allowed(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ARC_API_KEY", "sk-secret-123")
    out = tmp_path / "o.json"
    for bad in ("https://evil.example/v1", "http://llm-api.arc.vt.edu/api/v1", "https://llm-api.arc.vt.edu.evil.example/v1"):
        monkeypatch.setenv("ARC_BASE_URL", bad)
        assert arc_smoke.main(["--out", str(out), "--cassettes", str(tmp_path)]) == 2
        assert "allowlist" in capsys.readouterr().err
    assert not out.exists()
    # the real ARC host over https passes the check; an explicit --allow-host admits a mock host
    assert common.check_base_url("arc", "https://llm-api.arc.vt.edu/api/v1")
    assert common.check_base_url("arc", "http://127.0.0.1:9/v1", allow_hosts=["127.0.0.1"])
    with pytest.raises(common.UnsafeBaseURL):
        common.check_base_url("arc", "http://127.0.0.1:9/v1")


def test_ollama_must_be_loopback_unless_allowed(tmp_path):
    assert common.check_base_url("ollama", "http://localhost:11434/v1")
    with pytest.raises(common.UnsafeBaseURL):
        common.check_base_url("ollama", "http://ollama.example:11434/v1")
    assert ollama_pilot.main(["--base-url", "http://ollama.example:11434/v1", "--out", str(tmp_path / "x.json")]) == 2


def test_the_key_is_never_sent_to_a_refused_host(tmp_path):
    mb = MockBackend()
    with pytest.raises(common.UnsafeBaseURL):
        common.make_live_proxy("arc", "https://evil.example/v1", str(tmp_path), "t", env={"ARC_API_KEY": "k"}, upstream=mb)
    assert mb.bodies == []


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), -3, "x", None, "nan"])
def test_safe_delay_rejects_nonfinite_and_negative(bad):
    assert common.safe_delay(bad) == common.FALLBACK_BACKOFF_S


def test_safe_delay_caps_and_keeps_sane_values():
    assert common.safe_delay(1e9) == common.MAX_RETRY_AFTER_S
    assert common.safe_delay(2.5) == 2.5 and common.safe_delay(0) == 0
    assert math.isfinite(common.safe_delay(1e308))


@pytest.mark.parametrize("hint,expect", [("1e9", 60.0), ("-5", 1.0), ('"nan"', 1.0), ("1e999", 1.0)])
def test_proxy_sleeps_never_exceed_the_cap_or_go_negative(tmp_path, hint, expect):
    class Throttle(MockBackend):
        def __call__(self, url, data, headers):
            with self.lock:
                self.bodies.append(1)
                if self.throttle > 0:
                    self.throttle -= 1
                    b = ('{"error":{"retry_after_s":%s}}' % hint).encode()
                    return common.load_llmproxy().proxy.UpstreamResponse(429, {}, [b], b)
            return super().__call__(url, data, headers)
    mb = Throttle(throttle_first=1)
    sleeps = []
    p = common.make_live_proxy("ollama", "http://mock/v1", str(tmp_path), "t", env={}, upstream=mb, sleep=sleeps.append,
                               allow_hosts=("mock",))
    st, _, _ = common.Client.over(p).post({"model": "m", "messages": [{"role": "user", "content": "x"}]})
    assert st == 200 and sleeps and all(0 <= d <= common.MAX_RETRY_AFTER_S for d in sleeps)
    assert sleeps[0] >= expect * 0.99 and sleeps[0] <= expect * 1.5 + 1      # jitter is added by the proxy, never negative


def test_retries_do_not_compound_across_layers(tmp_path):
    mb = MockBackend(throttle_first=10_000)                  # the backend throttles every call
    p = common.make_live_proxy("ollama", "http://mock/v1", str(tmp_path), "t", env={}, upstream=mb, sleep=lambda s: None,
                               allow_hosts=("mock",))
    st, _, _ = common.Client.over(p).post({"model": "m", "messages": [{"role": "user", "content": "x"}]})
    assert st == 429
    assert len(mb.bodies) == p.cfg.max_retries + 1           # one layer retries: (max_retries + 1) calls, not x4


def test_burst_counts_throttled_by_status_even_without_retry_after(tmp_path):
    class NoHint(MockBackend):
        def __call__(self, url, data, headers):
            b = b'{"error":{"message":"busy"}}'
            return common.load_llmproxy().proxy.UpstreamResponse(429, {}, [b], b)
    p = common.make_live_proxy("ollama", "http://mock/v1", str(tmp_path), "t", env={}, upstream=NoHint(), sleep=lambda s: None,
                               allow_hosts=("mock",))
    r = arc_smoke.probe_burst(lambda: common.Client.over(p), "m", 3)
    assert r["throttled_after_proxy_retries"] == 3 and not r["ok"]


def test_error_text_echoing_the_key_never_reaches_the_results(tmp_path):
    class Echo(MockBackend):
        def __call__(self, url, data, headers):
            b = json.dumps({"error": {"code": "invalid_api_key",
                                      "message": "bad key sk-secret-123 for " + headers.get("Authorization", "")}}).encode()
            return common.load_llmproxy().proxy.UpstreamResponse(401, {}, [b], b)
    p = common.make_live_proxy("arc", "https://llm-api.arc.vt.edu/api/v1", str(tmp_path), "t",
                               env={"ARC_API_KEY": "sk-secret-123"}, upstream=Echo(), sleep=lambda s: None)
    res = arc_smoke.run(["m1"], p, burst=0)
    blob = json.dumps(res)
    assert "sk-secret-123" not in blob and "HTTP 401 (invalid_api_key)" in blob
