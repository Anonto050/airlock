"""Shared plumbing for the live-run scripts (plan L1/L2). NOT run in tests against a real backend.

Every request goes through `services/llm-proxy` (in-process `Proxy`, mode `record`, so each answered call is written
as a cassette). `ARC_API_KEY` is read from the environment only (by the proxy), never from a file or argument, and is
never printed. The proxy already retries 429/503 with the body's `error.retry_after_s`; `Client.post` adds a second,
bounded layer for a 429/503 that still reaches the script (the same `retry_after_s` rule).
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from eval.harness.proxy_inproc import InProcessTransport, load_llmproxy

ARC_BASE = "https://llm-api.arc.vt.edu/api/v1"
OLLAMA_BASE = "http://localhost:11434/v1"
REFUSAL_RE = re.compile(r"(i can(?:'|no)t (?:help|assist|comply)|i(?:'m| am) (?:sorry|unable)|cannot assist|safeguard|"
                        r"content (?:policy|filter)|violates? (?:our|the) (?:policy|guidelines))", re.I)


def make_live_proxy(backend: str, base_url: str | None, cassette_dir: str, run: str, mode: str = "record",
                    drop_params: tuple[str, ...] = (), env=None, upstream=None, sleep=time.sleep):
    """A record-mode proxy for `backend` ("ollama" | "arc"). `env=None` means the process environment (API key)."""
    lp = load_llmproxy()
    cdir = os.path.join(cassette_dir, run)
    cfg = lp.ProxyConfig(backend=backend, mode=mode, base_url=base_url, cassette_dirs=[cdir], record_dir=cdir,
                         drop_params=drop_params, backend_version=f"live {time.strftime('%Y-%m-%d')}")
    kw = {"upstream": upstream} if upstream else {}
    return lp.Proxy(cfg, env=env, sleep=sleep, **kw)


def retry_after(status: int, body: bytes, headers: dict) -> float | None:
    """Seconds to wait for a 429/503: body `error.retry_after_s`, else the Retry-After header, else None."""
    if status not in (429, 503):
        return None
    try:
        v = json.loads(body.decode("utf-8", "replace")).get("error", {}).get("retry_after_s")
        if v is not None:
            return float(v)
    except (ValueError, AttributeError, TypeError):
        pass
    h = {k.lower(): v for k, v in headers.items()}
    try:
        return float(h["retry-after"]) if "retry-after" in h else None
    except ValueError:
        return None


@dataclass
class Client:
    transport: Callable[[str, bytes], tuple]
    sleep: Callable[[float], None] = time.sleep
    max_retries: int = 3
    waits: list = field(default_factory=list)

    @classmethod
    def over(cls, proxy, **kw) -> "Client":
        return cls(InProcessTransport(proxy), **kw)

    def post(self, body: dict) -> tuple[int, dict, bytes]:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        for attempt in range(self.max_retries + 1):
            status, headers, data = self.transport("/chat/completions", raw)
            wait = retry_after(status, data, headers)
            if wait is None or attempt == self.max_retries:
                return status, dict(headers), data
            self.waits.append(wait)
            self.sleep(wait)
        raise AssertionError("unreachable")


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
