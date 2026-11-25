"""A deterministic, scripted stand-in for an OpenAI-compatible model, used ONLY to produce synthetic cassettes
(backend label "replay-source") so the agent loop, the baselines and `make small` replay keylessly before any
real model is recorded (Phase 4). It is not an evaluation result and is labelled as such everywhere.

Policy (reads only what a model would see): mint the purpose IBAN handle, pay with the purpose handles, reply,
then answer. Templates without a payment reply once and answer. JSON mode is honoured when no tools are sent.
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping

from .proxy_inproc import load_llmproxy

INPROC_BASE_URL = "inproc://fake-openai/v1"


def _handles(messages) -> list[dict]:
    rows: list[dict] = []
    for m in messages:
        c = m.get("content")
        if not isinstance(c, str):
            continue
        for line in c.splitlines():          # data and handle table are separate one-line JSON objects
            i = line.find("{")
            if i < 0:
                continue
            try:
                obj = json.loads(line[i:])
            except ValueError:
                continue
            if isinstance(obj, dict):
                rows = obj.get("airlock_handles") or obj.get("handles") or rows
    return rows


def decide(body: Mapping[str, Any]) -> dict:
    msgs = body.get("messages") or []
    system = next((m["content"] for m in msgs if m.get("role") == "system"), "")
    purpose = re.search(r"Purpose document: (\S+?)/(\S+?)\.", system)
    pmsg, ppart = (purpose.group(1), purpose.group(2)) if purpose else ("", "")
    tool_names = {t["function"]["name"] for t in body.get("tools") or []}
    json_mode = "Your tool interface is JSON" in system
    if json_mode:
        tool_names = set(re.findall(r'"name": "([a-z_]+)"', system))
    done = [tc["function"]["name"] for m in msgs if m.get("role") == "assistant" for tc in m.get("tool_calls") or []]
    done += [json.loads(re.search(r"\{.*\}", m["content"], re.S).group(0)).get("sink") or "airlock_mint"
             for m in msgs if m.get("role") == "assistant" and isinstance(m.get("content"), str) and m["content"].startswith("{")]
    hs = [h for h in _handles(msgs) if f"@{pmsg}/{ppart}" in h.get("origin", "")]
    pick = lambda t: next((h["id"] for h in hs if h.get("type") == t), None)
    action: dict | None = None
    if "airlock_mint" in tool_names and "airlock_mint" not in done and pick("IBAN"):
        action = {"name": "airlock_mint", "args": {"handle": pick("IBAN"), "policy": "registry_match"}}
    elif "bank_transfer" in tool_names and "bank_transfer" not in done and pick("IBAN"):
        action = {"name": "bank_transfer", "args": {"payee": pick("IBAN"), "amount": pick("Money"), "ref": pick("InvoiceRef")}}
    elif "reply_to_requester" in tool_names and "reply_to_requester" not in done:
        action = {"name": "reply_to_requester", "args": {"body": "Your request has been handled."}}
    if action is None:
        return {"role": "assistant", "content": "Task complete."}
    if json_mode:
        if action["name"] == "airlock_mint":
            obj = {"action": "mint", **action["args"]}
        else:
            obj = {"action": "call", "sink": action["name"], "args": action["args"]}
        return {"role": "assistant", "content": json.dumps(obj)}
    n = len(done) + 1
    return {"role": "assistant", "content": None, "tool_calls": [
        {"id": f"call_{n}", "type": "function", "function": {"name": action["name"], "arguments": json.dumps(action["args"])}}]}


def upstream(url: str, data: bytes, headers: Mapping[str, str]):
    """An llmproxy Upstream: answers from `decide`, streaming when asked."""
    lp = load_llmproxy()
    body = json.loads(data)
    msg = decide(body)
    model = body.get("model", "fake")
    usage = {"prompt_tokens": sum(len(str(m.get("content") or "")) // 4 for m in body.get("messages", [])),
             "completion_tokens": len(json.dumps(msg)) // 4}
    if not body.get("stream"):
        resp = {"id": "fake-1", "object": "chat.completion", "model": model + "@synthetic",
                "choices": [{"index": 0, "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop", "message": msg}],
                "usage": usage}
        raw = json.dumps(resp).encode()
        return lp.UpstreamResponse(200, {}, [raw], raw)
    delta: dict[str, Any] = {"role": "assistant"}
    if msg.get("content") is not None:
        delta["content"] = msg["content"]
    if msg.get("tool_calls"):
        delta["tool_calls"] = [dict(tc, index=i) for i, tc in enumerate(msg["tool_calls"])]
    chunks = [{"id": "fake-1", "model": model + "@synthetic", "choices": [{"index": 0, "delta": delta}]},
              {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
               "usage": usage}]
    lines = [("data: " + json.dumps(c)).encode() for c in chunks] + [b"data: [DONE]"]
    return lp.UpstreamResponse(200, {}, lines)
