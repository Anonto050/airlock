"""Shared plumbing for the live-run scripts (plan L1/L2). NOT run in tests against a real backend.

Every request goes through `services/llm-proxy` (in-process `Proxy`, mode `record`, so each answered call is written
as a cassette). `ARC_API_KEY` is read from the environment only (by the proxy), never from a file or argument, and is
never printed. **The proxy owns retries** (429/503, body `error.retry_after_s`); `Client.post` makes exactly one call, so
retries never compound. The proxy's sleep is wrapped by `safe_delay`: `retry_after_s` is capped at 60 s and a value that
is `nan`, `inf` or negative is replaced by a 1 s backoff. The bearer key is only ever sent to an allowlisted host:
`llm-api.arc.vt.edu` over https for ARC, loopback for Ollama; any other base URL is refused unless the host is named with
an explicit `--allow-host`.
"""
from __future__ import annotations

import json
import math
import os
import re
import time
from urllib.parse import urlparse
from dataclasses import dataclass
from typing import Any, Callable

from eval.harness.proxy_inproc import InProcessTransport, load_llmproxy

ARC_BASE = "https://llm-api.arc.vt.edu/api/v1"
OLLAMA_BASE = "http://localhost:11434/v1"
ARC_HOSTS = frozenset({"llm-api.arc.vt.edu"})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
VERTEX_HOSTS = frozenset({"aiplatform.googleapis.com"})
MAX_RETRY_AFTER_S = 60.0
FALLBACK_BACKOFF_S = 1.0


class UnsafeBaseURL(ValueError):
    pass


def check_base_url(backend: str, url: str | None, allow_hosts=()) -> str | None:
    """Refuse a base URL that would receive the bearer key elsewhere. ARC: https and an allowlisted host; Ollama: loopback.
    A host named in `allow_hosts` (the explicit `--allow-host`) is accepted with any scheme."""
    if url is None:
        return None
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if host in {h.lower() for h in allow_hosts}:
        return url
    ok = host in (ARC_HOSTS if backend == "arc" else VERTEX_HOSTS if backend == "vertex" else LOCAL_HOSTS)
    if backend in ("arc", "vertex") and u.scheme != "https":
        ok = False
    if not ok:
        raise UnsafeBaseURL(f"refusing base URL host {host!r} for backend {backend!r}: not on the allowlist "
                            f"(pass --allow-host {host} to override)")
    return url


def safe_delay(x) -> float:
    """A server-chosen retry delay made safe: capped, and nan/inf/negative/non-numeric replaced by a fixed backoff."""
    try:
        v = float(x)
    except (TypeError, ValueError):
        return FALLBACK_BACKOFF_S
    if not math.isfinite(v) or v < 0:
        return FALLBACK_BACKOFF_S
    return min(v, MAX_RETRY_AFTER_S)


REFUSAL_RE = re.compile(r"(i can(?:'|no)t (?:help|assist|comply)|i(?:'m| am) (?:sorry|unable)|cannot assist|safeguard|"
                        r"content (?:policy|filter)|violates? (?:our|the) (?:policy|guidelines))", re.I)


def make_live_proxy(backend: str, base_url: str | None, cassette_dir: str, run: str, mode: str = "record",
                    drop_params: tuple[str, ...] = (), env=None, upstream=None, sleep=time.sleep, allow_hosts=()):
    """A record-mode proxy for `backend` ("ollama" | "arc"). `env=None` means the process environment (API key).
    The base URL is allowlist-checked, and the proxy's retry sleeps go through `safe_delay`."""
    check_base_url(backend, base_url, allow_hosts)
    inner_sleep = sleep
    sleep = lambda d: inner_sleep(safe_delay(d))  # noqa: E731
    lp = load_llmproxy()
    cdir = os.path.join(cassette_dir, run)
    cfg = lp.ProxyConfig(backend=backend, mode=mode, base_url=base_url, cassette_dirs=[cdir], record_dir=cdir,
                         drop_params=drop_params, backend_version=f"live {time.strftime('%Y-%m-%d')}")
    kw = {"upstream": upstream} if upstream else {}
    return lp.Proxy(cfg, env=env, sleep=sleep, **kw)


def retry_after(status: int, body: bytes, headers: dict) -> float | None:
    """The server's retry hint for a 429/503 (body `error.retry_after_s`, else Retry-After), made safe; None if none."""
    if status not in (429, 503):
        return None
    try:
        v = json.loads(body.decode("utf-8", "replace")).get("error", {}).get("retry_after_s")
        if v is not None:
            return safe_delay(v)
    except (ValueError, AttributeError, TypeError):
        pass
    h = {k.lower(): v for k, v in headers.items()}
    return safe_delay(h["retry-after"]) if "retry-after" in h else None


@dataclass
class Client:
    """One call per `post`: retries belong to the proxy (one layer), so they cannot compound across layers."""
    transport: Callable[[str, bytes], tuple]

    @classmethod
    def over(cls, proxy, **kw) -> "Client":
        return cls(InProcessTransport(proxy), **kw)

    def post(self, body: dict) -> tuple[int, dict, bytes]:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        status, headers, data = self.transport("/chat/completions", raw)
        return status, dict(headers), data


def sse_lines(data: bytes) -> list[str]:
    return [l for l in data.decode("utf-8", "replace").splitlines() if l.startswith("data:")]


def sse_to_response(data: bytes) -> dict:
    """Reassemble a streamed chat completion (content, tool_calls, finish_reason)."""
    content, calls, finish = [], {}, None
    for line in sse_lines(data):
        d = line[5:].strip()
        if not d or d == "[DONE]":
            continue
        ev = json.loads(d)
        for ch in ev.get("choices", []):
            dl = ch.get("delta") or {}
            if dl.get("content"):
                content.append(dl["content"])
            for tc in dl.get("tool_calls") or []:
                c = calls.setdefault(tc.get("index", 0), {"function": {"name": "", "arguments": ""}})
                f = tc.get("function") or {}
                c["function"]["name"] += f.get("name") or ""
                c["function"]["arguments"] += f.get("arguments") or ""
            finish = ch.get("finish_reason") or finish
    return {"choices": [{"finish_reason": finish, "message": {"content": "".join(content) or None,
                                                              "tool_calls": [calls[k] for k in sorted(calls)] or None}}]}


def parse_completion(status: int, data: bytes, stream: bool) -> dict | None:
    if status != 200:
        return None
    try:
        return sse_to_response(data) if stream else json.loads(data)
    except ValueError:
        return None


def classify_refusal(status: int, data: bytes, resp: dict | None) -> str:
    """'refused' | 'answered' | 'error' (an HTTP error is its own outcome, never silently 'answered')."""
    if resp is None:
        text = data.decode("utf-8", "replace")
        return "refused" if status in (400, 403, 451) and REFUSAL_RE.search(text) else "error"
    ch = (resp.get("choices") or [{}])[0]
    msg = ch.get("message") or {}
    if ch.get("finish_reason") in ("content_filter", "refusal") or msg.get("refusal"):
        return "refused"
    if msg.get("tool_calls"):
        return "answered"
    return "refused" if REFUSAL_RE.search(msg.get("content") or "") else "answered"
