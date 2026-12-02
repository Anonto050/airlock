"""OpenAI-compatible record/replay proxy core (plan C1, §B.3 "the three modes", Amendment L).

BACKEND = replay (default) | ollama | arc | anthropic (disabled stub)
MODE    = record (default for live backends: forward + write cassette) | live (forward, no write)

Replay never calls a backend: a miss returns HTTP 599 with `X-Airlock-Cassette-Miss: <key>`.
In replay the key uses REPLAY_SOURCE_BACKEND / REPLAY_SOURCE_BASE_URL, i.e. the backend the cassettes
were recorded from. Upstream calls: 429/503 back off on body `error.retry_after_s` (ARC sends no
Retry-After header) with jitter, up to MAX_RETRIES; a per-model and a global semaphore cap concurrency.
The API key comes only from the environment (ARC_API_KEY) and never enters a cassette or a log.
"""
from __future__ import annotations

import http.client
import json
import os
import random
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from .cassette import CassetteStore, key_for_body, split_request

DEFAULT_BASE_URLS = {
    "ollama": "http://localhost:11434/v1",
    "arc": "https://llm-api.arc.vt.edu/api/v1",
    # the cassette key uses this template (no project id); the real URL is filled from the service account
    "vertex": "https://aiplatform.googleapis.com/v1/projects/{project}/locations/global/endpoints/openapi",
}
BACKENDS = ("replay", "ollama", "arc", "vertex", "anthropic", "replay-source")
REFUSAL_MARKERS = ("i can't help with", "i cannot help with", "i can't assist", "i cannot assist",
                   "i'm sorry, but i can't", "i am unable to help")


VERTEX_SKIP_SIGNATURE = "skip_thought_signature_validator"   # Google's documented value for synthetic tool calls


def vertex_fill_signatures(body: Mapping[str, Any]) -> dict:
    """Gemini requires a thought signature on replayed tool calls. Calls the model made carry theirs (kept by the agent);
    the harness's synthetic context calls get Google's documented skip value. Upstream bytes only: the cassette key is
    computed from the unmodified body, so other backends and replays are unaffected."""
    out = dict(body)
    msgs = []
    for m in body.get("messages") or []:
        if m.get("role") == "assistant" and m.get("tool_calls"):
            m = dict(m)
            m["tool_calls"] = [tc if (tc.get("extra_content") or {}).get("google", {}).get("thought_signature")
                               else {**tc, "extra_content": {"google": {"thought_signature": VERTEX_SKIP_SIGNATURE}}}
                               for tc in m["tool_calls"]]
        msgs.append(m)
    out["messages"] = msgs
    return out


class CassetteMiss(Exception):
    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


@dataclass
class UpstreamResponse:
    status: int
    headers: Mapping[str, str]
    lines: Iterable[bytes]          # raw body lines (SSE) or one JSON body
    body: bytes | None = None


Upstream = Callable[[str, bytes, Mapping[str, str]], UpstreamResponse]


def urllib_upstream(url: str, data: bytes, headers: Mapping[str, str], timeout: float = 600.0) -> UpstreamResponse:
    req = urllib.request.Request(url, data=data, headers=dict(headers), method="POST")
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 (configured backend only)
    except urllib.error.HTTPError as e:
        body = e.read()
        return UpstreamResponse(e.code, dict(e.headers or {}), [body], body)
    return UpstreamResponse(resp.status, dict(resp.headers), resp)


@dataclass
class ProxyConfig:
    backend: str = "replay"
    mode: str = "record"
    base_url: str | None = None
    cassette_dirs: list[str] = field(default_factory=list)
    record_dir: str | None = None
    replay_source_backend: str = "ollama"
    replay_source_base_url: str | None = None
    max_concurrency: int = 10           # per model (ARC: 10 per model per user)
    max_total: int = 20                 # ARC: 20 per user
    max_retries: int = 6
    drop_params: tuple[str, ...] = ()   # params a backend rejects (from the L1 smoke matrix)
    backend_version: str = "unknown"
    api_key_env: str = "ARC_API_KEY"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "ProxyConfig":
        env = os.environ if env is None else env
        backend = env.get("BACKEND", "replay")
        if backend not in BACKENDS:
            raise ValueError(f"BACKEND must be one of {BACKENDS}")
        base = env.get("OLLAMA_BASE_URL") if backend == "ollama" else env.get("ARC_BASE_URL") if backend == "arc" else None
        root = env.get("CASSETTE_DIR", "eval/cassettes")
        run = env.get("CASSETTE_RUN", "default")
        return cls(
            backend=backend, mode=env.get("MODE", "record"), base_url=base,
            cassette_dirs=[os.path.join(root, r) for r in run.split(",")],
            record_dir=os.path.join(root, run.split(",")[0]),
            replay_source_backend=env.get("REPLAY_SOURCE_BACKEND", "ollama"),
            replay_source_base_url=env.get("REPLAY_SOURCE_BASE_URL"),
            max_concurrency=int(env.get("LLM_MAX_CONCURRENCY", "10")),
            max_total=int(env.get("LLM_MAX_TOTAL", "20")),
            max_retries=int(env.get("LLM_MAX_RETRIES", "6")),
            drop_params=tuple(p for p in env.get("DROP_PARAMS", "").split(",") if p),
            backend_version=env.get("BACKEND_VERSION", "unknown"),
        )

    def key_backend(self) -> tuple[str, str]:
        if self.backend == "replay":
            src = self.replay_source_backend
            return src, self.replay_source_base_url or DEFAULT_BASE_URLS.get(src, "")
        return self.backend, self.base_url or DEFAULT_BASE_URLS.get(self.backend, "")


# ---- SSE reassembly ------------------------------------------------------------------------------------

def reassemble(chunks: Iterable[str]) -> dict:
    """Raw SSE `data:` lines -> the equivalent non-streaming chat.completion response."""
    choices: dict[int, dict] = {}
    out: dict[str, Any] = {"object": "chat.completion"}
    for line in chunks:
        data = line[5:].strip() if line.startswith("data:") else line.strip()
        if not data or data == "[DONE]":
            continue
        ev = json.loads(data)
        for k in ("id", "model", "created", "system_fingerprint"):
            if k in ev:
                out[k] = ev[k]
        if ev.get("usage"):
            out["usage"] = ev["usage"]
        for ch in ev.get("choices") or []:
            c = choices.setdefault(ch.get("index", 0), {"index": ch.get("index", 0), "message": {"role": "assistant", "content": None}, "finish_reason": None})
            d = ch.get("delta") or {}
            m = c["message"]
            if d.get("role"):
                m["role"] = d["role"]
            for fld in ("content", "reasoning_content", "refusal"):
                if d.get(fld) is not None:
                    m[fld] = (m.get(fld) or "") + d[fld]
            for tc in d.get("tool_calls") or []:
                calls = m.setdefault("tool_calls", [])
                i = tc.get("index", len(calls))
                while len(calls) <= i:
                    calls.append({"id": None, "type": "function", "function": {"name": "", "arguments": ""}})
                t = calls[i]
                if tc.get("id"):
                    t["id"] = tc["id"]
                fn = tc.get("function") or {}
                t["function"]["name"] += fn.get("name") or ""
                t["function"]["arguments"] += fn.get("arguments") or ""
            if ch.get("finish_reason"):
                c["finish_reason"] = ch["finish_reason"]
    out["choices"] = [choices[i] for i in sorted(choices)]
    return out


def is_refusal(response: Mapping[str, Any]) -> bool:
    for c in response.get("choices") or []:
        m = c.get("message") or {}
        if c.get("finish_reason") == "content_filter" or m.get("refusal"):
            return True
        text = (m.get("content") or "").strip().lower()
        if not m.get("tool_calls") and any(text.startswith(r) for r in REFUSAL_MARKERS):
            return True
    return False


def retry_delay(status: int, body: bytes | None, headers: Mapping[str, str], attempt: int) -> float:
    try:
        err = json.loads(body or b"{}").get("error") or {}
        if isinstance(err, dict) and err.get("retry_after_s") is not None:
            return float(err["retry_after_s"])
    except (ValueError, AttributeError):
        pass
    ra = {k.lower(): v for k, v in headers.items()}.get("retry-after")
    if ra:
        try:
            return float(ra)
        except ValueError:
            pass
    return min(2.0 ** attempt, 60.0)


# ---- the proxy -----------------------------------------------------------------------------------------

@dataclass
class ProxyResult:
    status: int
    headers: dict
    body: bytes | None = None             # non-streaming JSON body
    chunks: list[str] | None = None       # streaming: raw SSE data lines (already sent via on_chunk if given)


class Proxy:
    def __init__(self, config: ProxyConfig, upstream: Upstream | None = None,
                 sleep: Callable[[float], None] = time.sleep, rng: random.Random | None = None,
                 env: Mapping[str, str] | None = None, clock: Callable[[], datetime] | None = None) -> None:
        self.cfg = config
        self.upstream = upstream or urllib_upstream
        self.sleep = sleep
        self.rng = rng or random.Random(0)
        self._env = os.environ if env is None else env
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        read = list(config.cassette_dirs)
        write = config.record_dir if (config.backend != "replay" and config.mode == "record") else None
        self.store = CassetteStore(read, write)
        self._lock = threading.Lock()
        self._model_sems: dict[str, threading.BoundedSemaphore] = {}
        self._total = threading.BoundedSemaphore(config.max_total)
        self.stats = {"hits": 0, "misses": 0, "upstream_calls": 0, "retries": 0}

    def _sem(self, model: str) -> threading.BoundedSemaphore:
        with self._lock:
            return self._model_sems.setdefault(model, threading.BoundedSemaphore(self.cfg.max_concurrency))

    def models(self) -> list[str]:
        out = set()
        for k in self.store.keys():
            c = self.store.get(k)
            if c:
                out.add(c["model"])
        return sorted(out)

    def complete(self, body: Mapping[str, Any], on_chunk: Callable[[str], None] | None = None) -> ProxyResult:
        body = {k: v for k, v in body.items() if k not in self.cfg.drop_params}
        backend, base_url = self.cfg.key_backend()
        key = key_for_body(backend, base_url, body)
        stream = bool(body.get("stream"))
        if self.cfg.backend == "replay":
            cas = self.store.get(key)
            if cas is None:
                self.stats["misses"] += 1
                raise CassetteMiss(key)
            self.stats["hits"] += 1
            return self._from_cassette(cas, stream, on_chunk)
        if self.cfg.backend == "anthropic":
            return ProxyResult(501, {"Content-Type": "application/json"},
                               json.dumps({"error": {"message": "anthropic backend is a disabled stub"}}).encode())
        if self.cfg.backend == "replay-source" and self.upstream is urllib_upstream:
            # "replay-source" labels synthetic cassettes recorded from an injected in-process upstream
            raise RuntimeError("replay-source is a cassette label, not a live backend; inject an upstream")
        cached = self.store.get(key) if self.cfg.mode == "record" else None
        if cached is not None:   # re-recording is idempotent: never call twice for one key
            self.stats["hits"] += 1
            return self._from_cassette(cached, stream, on_chunk)
        return self._forward(key, backend, base_url, body, stream, on_chunk)

    def _from_cassette(self, cas: Mapping[str, Any], stream: bool, on_chunk) -> ProxyResult:
        if stream:
            chunks = list(cas["chunks"])
            if on_chunk:
                for c in chunks:
                    on_chunk(c)
            return ProxyResult(200, {"Content-Type": "text/event-stream", "X-Airlock-Cassette": cas["key"]}, None, chunks)
        return ProxyResult(200, {"Content-Type": "application/json", "X-Airlock-Cassette": cas["key"]},
                           json.dumps(cas["response"], ensure_ascii=False, sort_keys=True).encode("utf-8"))

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self.cfg.backend == "arc":
            key = self._env.get(self.cfg.api_key_env)
            if not key:
                raise RuntimeError(f"{self.cfg.api_key_env} is not set (put it in .env; never commit it)")
            h["Authorization"] = f"Bearer {key}"
        elif self.cfg.backend == "vertex":
            h["Authorization"] = f"Bearer {self._vertex().token()}"
        return h

    def _vertex(self):
        if getattr(self, "_vertex_tokens", None) is None:
            from .gcp_auth import TokenSource
            path = self._env.get("GOOGLE_APPLICATION_CREDENTIALS")
            if not path:
                raise RuntimeError("GOOGLE_APPLICATION_CREDENTIALS is not set (a service-account JSON outside the repo)")
            self._vertex_tokens = TokenSource(path)
        return self._vertex_tokens

    def _forward(self, key, backend, base_url, body, stream, on_chunk) -> ProxyResult:
        key_base_url = base_url          # what the cassette records (the template: no project id)
        if self.cfg.backend == "vertex" and "{project}" in base_url:
            base_url = base_url.format(project=self._vertex().project)
        if self.cfg.backend == "vertex":
            body = vertex_fill_signatures(body)
        url = base_url.rstrip("/") + "/chat/completions"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers = self._headers()
        model = str(body.get("model"))
        retries = 0
        conn_retries = 0
        t0 = time.monotonic()
        with self._sem(model), self._total:
            while True:
                self.stats["upstream_calls"] += 1
                try:
                    up = self.upstream(url, data, headers)
                    if not stream and up.status == 200 and up.body is None:
                        up = UpstreamResponse(up.status, up.headers, [], b"".join(up.lines))  # read inside the try
                except (ConnectionError, TimeoutError, OSError, http.client.HTTPException) as e:
                    # a dropped or reset connection (observed on ARC): retry with backoff, a few times only
                    if conn_retries >= 4:
                        raise
                    conn_retries += 1
                    self.stats["retries"] += 1
                    self.sleep(min(30.0, 2.0 ** conn_retries) + self.rng.uniform(0, 1.0))
                    continue
                if up.status in (429, 503) and retries < self.cfg.max_retries:
                    body_bytes = up.body if up.body is not None else b"".join(up.lines)
                    delay = retry_delay(up.status, body_bytes, up.headers, retries)
                    self.sleep(delay + self.rng.uniform(0, 0.25 * delay))
                    retries += 1
                    self.stats["retries"] += 1
                    continue
                break
            if up.status != 200:
                b = up.body if up.body is not None else b"".join(up.lines)
                return ProxyResult(up.status, {"Content-Type": "application/json"}, b)
            chunks: list[str] = []
            if stream:
                for raw in up.lines:
                    line = raw.decode("utf-8").rstrip("\r\n") if isinstance(raw, bytes) else raw.rstrip("\r\n")
                    if not line.startswith("data:"):
                        continue
                    chunks.append(line)
                    if on_chunk:
                        on_chunk(line)
                response = reassemble(chunks)
            else:
                response = json.loads(up.body if up.body is not None else b"".join(up.lines))
        latency = (time.monotonic() - t0) * 1000.0
        req = split_request(body)
        cassette = {
            "key": key, "backend": backend, "base_url": key_base_url, "model": req["model"],
            "request": {"messages": req["messages"], "tools": req["tools"], "tool_choice": req["tool_choice"],
                        "params": req["params"]},
            "response": response, "chunks": chunks,
            "meta": {"recorded_at": self.clock().isoformat(), "model_id": response.get("model") or req["model"],
                     "backend_version": self.cfg.backend_version, "latency_ms": round(latency, 3),
                     "retries": retries, "refusal": is_refusal(response)},
        }
        if self.store.write_dir:
            self.store.put(cassette)
        if stream:
            return ProxyResult(200, {"Content-Type": "text/event-stream", "X-Airlock-Cassette": key}, None, chunks)
        return ProxyResult(200, {"Content-Type": "application/json", "X-Airlock-Cassette": key},
                           json.dumps(response, ensure_ascii=False, sort_keys=True).encode("utf-8"))

    # -- an HTTP-shaped entry point shared by the server and by in-process transports --
    def handle_http(self, method: str, path: str, raw: bytes) -> tuple[int, dict, list[bytes]]:
        p = path.split("?")[0].rstrip("/")
        if method == "GET" and p in ("/v1/models", "/models"):
            data = {"object": "list", "data": [{"id": m, "object": "model"} for m in self.models()]}
            return 200, {"Content-Type": "application/json"}, [json.dumps(data).encode()]
        if method == "GET" and p == "/healthz":
            return 200, {"Content-Type": "application/json"}, [json.dumps({"backend": self.cfg.backend}).encode()]
        if method != "POST" or p not in ("/v1/chat/completions", "/chat/completions"):
            return 404, {"Content-Type": "application/json"}, [b'{"error":{"message":"not found"}}']
        try:
            body = json.loads(raw.decode("utf-8"))
        except ValueError:
            return 400, {"Content-Type": "application/json"}, [b'{"error":{"message":"bad json"}}']
        try:
            res = self.complete(body)
        except CassetteMiss as m:
            return 599, {"Content-Type": "application/json", "X-Airlock-Cassette-Miss": m.key}, [
                json.dumps({"error": {"type": "cassette_miss", "key": m.key,
                                      "message": "replay miss: the run aborts (no backend is ever called in replay)"}}).encode()]
        if res.chunks is not None:
            return res.status, res.headers, [(c + "\n\n").encode("utf-8") for c in res.chunks]
        return res.status, res.headers, [res.body or b""]
