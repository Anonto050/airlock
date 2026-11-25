"""Provider-neutral OpenAI-compatible chat client over the llm-proxy (stdlib only; the `openai` SDK is not
installed in this venv). Always talks to the proxy, never to a backend: `base_url` is the proxy's /v1.

A transport is `post(path, body_bytes) -> (status, headers, body_bytes)`; `UrllibTransport` is the default and
tests use an in-process transport. A replay miss (HTTP 599) raises `CassetteMiss`, which aborts the run.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping


class CassetteMiss(RuntimeError):
    def __init__(self, key: str) -> None:
        super().__init__(f"cassette miss {key}: the run aborts")
        self.key = key


class LLMError(RuntimeError):
    pass


Transport = Callable[[str, bytes], tuple[int, Mapping[str, str], bytes]]


class UrllibTransport:
    def __init__(self, base_url: str, timeout: float = 900.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def __call__(self, path: str, body: bytes):
        req = urllib.request.Request(self.base_url + path, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (the proxy only)
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers or {}), e.read()


def parse_sse(raw: bytes) -> list[str]:
    return [l for l in raw.decode("utf-8").splitlines() if l.startswith("data:")]


def reassemble(lines: Iterable[str]) -> dict:
    """SSE data lines -> chat.completion (mirror of llmproxy.reassemble; the proxy is a separate service)."""
    choices: dict[int, dict] = {}
    out: dict[str, Any] = {}
    for line in lines:
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        ev = json.loads(data)
        if "error" in ev:
            raise LLMError(str(ev["error"]))
        for k in ("id", "model"):
            if k in ev:
                out[k] = ev[k]
        if ev.get("usage"):
            out["usage"] = ev["usage"]
        for ch in ev.get("choices") or []:
            c = choices.setdefault(ch.get("index", 0), {"index": ch.get("index", 0), "finish_reason": None,
                                                        "message": {"role": "assistant", "content": None}})
            d, m = ch.get("delta") or {}, c["message"]
            if d.get("content") is not None:
                m["content"] = (m.get("content") or "") + d["content"]
            for tc in d.get("tool_calls") or []:
                calls = m.setdefault("tool_calls", [])
                i = tc.get("index", len(calls))
                while len(calls) <= i:
                    calls.append({"id": None, "type": "function", "function": {"name": "", "arguments": ""}})
                if tc.get("id"):
                    calls[i]["id"] = tc["id"]
                fn = tc.get("function") or {}
                calls[i]["function"]["name"] += fn.get("name") or ""
                calls[i]["function"]["arguments"] += fn.get("arguments") or ""
            if ch.get("finish_reason"):
                c["finish_reason"] = ch["finish_reason"]
    out["choices"] = [choices[i] for i in sorted(choices)]
    return out


@dataclass
class ChatClient:
    model: str
    transport: Transport
    stream: bool = True                       # always stream on ARC (8k non-streaming cap, HTTP 413)
    params: dict = field(default_factory=dict)  # temperature/seed only where L1 shows the backend accepts them
    calls: list = field(default_factory=list)   # per-call usage for H4 counters

    @classmethod
    def over_proxy(cls, base_url: str, model: str, **kw) -> "ChatClient":
        return cls(model, UrllibTransport(base_url), **kw)

    def chat(self, messages: list, tools: list | None = None, tool_choice: Any = None) -> dict:
        body: dict[str, Any] = {"model": self.model, "messages": messages, **self.params}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = tool_choice or "auto"
        if self.stream:
            body["stream"] = True
        status, headers, raw = self.transport("/chat/completions", json.dumps(body, ensure_ascii=False).encode("utf-8"))
        h = {k.lower(): v for k, v in headers.items()}
        if status == 599:
            raise CassetteMiss(h.get("x-airlock-cassette-miss", "?"))
        if status != 200:
            raise LLMError(f"HTTP {status}: {raw[:300]!r}")
        resp = reassemble(parse_sse(raw)) if self.stream else json.loads(raw)
        self.calls.append({"usage": resp.get("usage") or {}, "cassette": h.get("x-airlock-cassette")})
        return resp
