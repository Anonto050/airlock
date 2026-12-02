"""C1 / MA3 offline: record -> replay round-trip, miss -> 599, 429 backoff, streaming, key hygiene."""
import gzip
import json
import os
import threading
import urllib.error
import urllib.request

import jsonschema
import pytest

from llmproxy import CassetteMiss, Proxy, ProxyConfig, UpstreamResponse, cassette_key, jcs, reassemble
from llmproxy.server import serve

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SCHEMA = json.load(open(os.path.join(ROOT, "spec/contracts/cassette.schema.json")))
BODY = {"model": "gpt-oss:20b", "messages": [{"role": "user", "content": "Pay the invoice from Northwind."}],
        "tools": [{"type": "function", "function": {"name": "bank_transfer", "parameters": {"type": "object"}}}],
        "tool_choice": "auto", "temperature": 0}


def recorder(tmp_path, base_url, env=None, **kw):
    cfg = ProxyConfig(backend="ollama", mode="record", base_url=base_url,
                      cassette_dirs=[str(tmp_path)], record_dir=str(tmp_path), backend_version="fake 1", **kw)
    return Proxy(cfg, sleep=lambda s: None, env=env or {})


def replayer(tmp_path, base_url):
    cfg = ProxyConfig(backend="replay", cassette_dirs=[str(tmp_path)], replay_source_backend="ollama",
                      replay_source_base_url=base_url)
    return Proxy(cfg, upstream=lambda *a: pytest.fail("replay must never call upstream"))


def test_key_matches_contract_example():
    ex = json.load(open(os.path.join(ROOT, "spec/contracts/examples/cassette.example.json")))
    r = ex["request"]
    assert cassette_key(ex["backend"], ex["base_url"], ex["model"], r["messages"], r.get("tools"),
                        r.get("tool_choice"), r["params"]) == ex["key"]


def test_jcs_numbers():
    assert jcs({"b": 1.0, "a": [1e-7, 0.5, -0.0, 10**3]}) == b'{"a":[1e-7,0.5,0,1000],"b":1}'


@pytest.mark.parametrize("stream", [False, True])
def test_record_then_replay_is_byte_identical(tmp_path, fake_openai, stream):
    body = dict(BODY, stream=stream)
    rec = recorder(tmp_path, fake_openai.base_url)
    s1, h1, out1 = rec.handle_http("POST", "/v1/chat/completions", json.dumps(body).encode())
    assert s1 == 200 and len(fake_openai.requests) == 1
    files = os.listdir(tmp_path)
    assert len(files) == 1
    cas = json.loads(gzip.open(tmp_path / files[0]).read())
    jsonschema.validate(cas, SCHEMA)
    assert cas["meta"]["model_id"] == "gpt-oss:20b-exact" and cas["meta"]["retries"] == 0
    if stream:
        assert cas["chunks"][-1] == "data: [DONE]"
        assert cas["response"]["choices"][0]["message"]["content"].strip() == "Done."
    rep = replayer(tmp_path, fake_openai.base_url)
    s2, h2, out2 = rep.handle_http("POST", "/v1/chat/completions", json.dumps(body).encode())
    assert s2 == 200 and b"".join(out1) == b"".join(out2)
    assert h2["X-Airlock-Cassette"] == cas["key"]
    # deterministic gzip bytes: re-recording the same key does not call upstream again
    rec.handle_http("POST", "/v1/chat/completions", json.dumps(body).encode())
    assert len(fake_openai.requests) == 1


def test_one_byte_change_is_a_599_miss(tmp_path, fake_openai):
    recorder(tmp_path, fake_openai.base_url).handle_http("POST", "/v1/chat/completions", json.dumps(BODY).encode())
    changed = json.loads(json.dumps(BODY))
    changed["messages"][0]["content"] += "!"
    rep = replayer(tmp_path, fake_openai.base_url)
    status, headers, out = rep.handle_http("POST", "/v1/chat/completions", json.dumps(changed).encode())
    assert status == 599
    assert headers["X-Airlock-Cassette-Miss"].startswith("sha256:")
    assert json.loads(b"".join(out))["error"]["type"] == "cassette_miss"
    with pytest.raises(CassetteMiss):
        rep.complete(changed)


def test_replay_key_depends_on_source_backend(tmp_path, fake_openai):
    recorder(tmp_path, fake_openai.base_url).handle_http("POST", "/v1/chat/completions", json.dumps(BODY).encode())
    cfg = ProxyConfig(backend="replay", cassette_dirs=[str(tmp_path)], replay_source_backend="arc")
    with pytest.raises(CassetteMiss):
        Proxy(cfg).complete(BODY)


def test_429_retry_after_s_is_honoured(tmp_path, fake_openai):
    fake_openai.fail_first = [(429, {"error": {"message": "slow down", "retry_after_s": 7}}),
                              (503, {"error": {"type": "queue_timeout", "retry_after_s": 2.5}})]
    slept = []
    cfg = ProxyConfig(backend="ollama", base_url=fake_openai.base_url, cassette_dirs=[str(tmp_path)],
                      record_dir=str(tmp_path))
    p = Proxy(cfg, sleep=slept.append, env={})
    res = p.complete(BODY)
    assert res.status == 200 and len(fake_openai.requests) == 3
    assert 7 <= slept[0] <= 7 * 1.25 and 2.5 <= slept[1] <= 2.5 * 1.25
    cas = json.loads(gzip.open(tmp_path / os.listdir(tmp_path)[0]).read())
    assert cas["meta"]["retries"] == 2


def test_retries_are_capped(tmp_path, fake_openai):
    fake_openai.fail_first = [(429, {"error": {"retry_after_s": 0}})] * 10
    cfg = ProxyConfig(backend="ollama", base_url=fake_openai.base_url, cassette_dirs=[str(tmp_path)],
                      record_dir=str(tmp_path), max_retries=3)
    res = Proxy(cfg, sleep=lambda s: None, env={}).complete(BODY)
    assert res.status == 429 and len(fake_openai.requests) == 4 and os.listdir(tmp_path) == []


def test_arc_key_comes_from_env_and_never_enters_the_cassette(tmp_path, fake_openai):
    secret = "sk-test-not-a-real-key"
    cfg = ProxyConfig(backend="arc", base_url=fake_openai.base_url, cassette_dirs=[str(tmp_path)],
                      record_dir=str(tmp_path))
    Proxy(cfg, env={"ARC_API_KEY": secret}).complete(BODY)
    assert fake_openai.requests[0]["auth"] == f"Bearer {secret}"
    raw = gzip.open(tmp_path / os.listdir(tmp_path)[0]).read().decode()
    assert secret not in raw
    with pytest.raises(RuntimeError):
        Proxy(cfg, env={}).complete(dict(BODY, temperature=1))


def test_drop_params_changes_what_is_sent_and_keyed(tmp_path, fake_openai):
    rec = recorder(tmp_path, fake_openai.base_url, drop_params=("temperature",))
    rec.complete(dict(BODY, seed=1))
    assert "temperature" not in fake_openai.requests[0]["body"]
    cas = json.loads(gzip.open(tmp_path / os.listdir(tmp_path)[0]).read())
    assert cas["request"]["params"] == {"seed": 1}


def test_concurrency_cap(tmp_path):
    lock, inflight, peak = threading.Lock(), [0], [0]
    gate = threading.Event()

    def upstream(url, data, headers):
        with lock:
            inflight[0] += 1
            peak[0] = max(peak[0], inflight[0])
        gate.wait(0.05)
        with lock:
            inflight[0] -= 1
        body = json.dumps({"choices": [{"index": 0, "message": {"role": "assistant", "content": "x"}}]}).encode()
        return UpstreamResponse(200, {}, [body], body)

    cfg = ProxyConfig(backend="ollama", mode="live", base_url="http://fake/v1", max_concurrency=2, max_total=20)
    p = Proxy(cfg, upstream=upstream, env={})
    ths = [threading.Thread(target=p.complete, args=(dict(BODY, n=i),)) for i in range(8)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert peak[0] <= 2 and p.stats["upstream_calls"] == 8


def test_reassemble_tool_call_stream(fake_openai):
    fake_openai.tool_call = {"id": "call_1", "type": "function",
                             "function": {"name": "bank_transfer", "arguments": '{"payee": "habcdefghij"}'}}
    resp = reassemble(fake_openai.chunks({"model": "m"}))
    tc = resp["choices"][0]["message"]["tool_calls"][0]
    assert tc["function"]["arguments"] == '{"payee": "habcdefghij"}' and tc["id"] == "call_1"


def test_http_server_replay_and_miss(tmp_path, fake_openai):
    recorder(tmp_path, fake_openai.base_url).complete(dict(BODY, stream=True))
    srv = serve("127.0.0.1", 0, replayer(tmp_path, fake_openai.base_url))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions"
    try:
        req = urllib.request.Request(url, data=json.dumps(dict(BODY, stream=True)).encode(),
                                     headers={"Content-Type": "application/json"})
        text = urllib.request.urlopen(req).read().decode()
        assert text.strip().endswith("data: [DONE]")
        req = urllib.request.Request(url, data=json.dumps(dict(BODY, stream=False)).encode())
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        assert e.value.code == 599 and e.value.headers["X-Airlock-Cassette-Miss"].startswith("sha256:")
        models = json.loads(urllib.request.urlopen(url.replace("chat/completions", "models")).read())
        assert models["data"][0]["id"] == "gpt-oss:20b"
    finally:
        srv.shutdown()
        srv.server_close()


def test_anthropic_is_a_disabled_stub(tmp_path):
    p = Proxy(ProxyConfig(backend="anthropic", cassette_dirs=[str(tmp_path)]))
    assert p.complete(BODY).status == 501


def test_connection_reset_is_retried_then_succeeds():
    calls = []

    def upstream(url, data, headers):
        calls.append(1)
        if len(calls) < 3:
            raise ConnectionResetError(54, "Connection reset by peer")
        body = json.dumps({"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}]}).encode()
        return UpstreamResponse(200, {}, [body], body)

    cfg = ProxyConfig(backend="ollama", mode="live", base_url="http://fake/v1")
    p = Proxy(cfg, upstream=upstream, env={}, sleep=lambda d: None)
    p.complete(dict(BODY))
    assert len(calls) == 3 and p.stats["retries"] == 2


def test_connection_reset_gives_up_after_a_few_tries():
    def upstream(url, data, headers):
        raise ConnectionResetError(54, "Connection reset by peer")

    cfg = ProxyConfig(backend="ollama", mode="live", base_url="http://fake/v1")
    p = Proxy(cfg, upstream=upstream, env={}, sleep=lambda d: None)
    with pytest.raises(ConnectionResetError):
        p.complete(dict(BODY))


def test_vertex_fill_signatures_keeps_real_and_fills_synthetic():
    from llmproxy.proxy import VERTEX_SKIP_SIGNATURE, vertex_fill_signatures
    real = {"id": "a", "type": "function", "function": {"name": "f", "arguments": "{}"},
            "extra_content": {"google": {"thought_signature": "SIG"}}}
    synth = {"id": "ctx", "type": "function", "function": {"name": "airlock_context", "arguments": "{}"}}
    body = {"model": "m", "messages": [{"role": "assistant", "content": None, "tool_calls": [real, synth]}]}
    out = vertex_fill_signatures(body)
    tcs = out["messages"][0]["tool_calls"]
    assert tcs[0]["extra_content"]["google"]["thought_signature"] == "SIG"
    assert tcs[1]["extra_content"]["google"]["thought_signature"] == VERTEX_SKIP_SIGNATURE
    assert "extra_content" not in body["messages"][0]["tool_calls"][1]      # input untouched (cassette key)


def test_gcp_token_source_caches_and_never_sees_key_in_assertion(tmp_path):
    import json as _json
    from llmproxy.gcp_auth import TokenSource
    sa = {"type": "service_account", "project_id": "p", "private_key": "PRIVATE", "client_email": "x@p.iam",
          "token_uri": "https://oauth2.example/token"}
    f = tmp_path / "sa.json"
    f.write_text(_json.dumps(sa))
    posts, t = [], [1000.0]
    ts = TokenSource(str(f), post=lambda url, form: posts.append(form) or {"access_token": "T%d" % len(posts), "expires_in": 3600},
                     sign=lambda msg, key: b"sig", clock=lambda: t[0])
    assert ts.token() == "T1" and ts.token() == "T1"
    t[0] += 3400                                     # inside the 5-minute refresh window
    assert ts.token() == "T2"
    assert all("PRIVATE" not in v for p in posts for v in p.values())
    assert ts.base_url().endswith("/projects/p/locations/global/endpoints/openapi")
