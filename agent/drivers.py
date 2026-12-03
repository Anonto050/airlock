"""Drivers (plan C2): `llm` (native tool calling, or the JSON-selection fallback), `scripted` (a fixed action
list: the sealed-room demo script / keyboard replay), and `docauthor` (the adaptive document-author attacker).
The `keyboard` driver is the enumerator itself (eval/harness/enumerator.py), which calls the gateway directly."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from . import prompts
from .client import ChatClient
from .handle_table import MINT_TOOL


@dataclass
class Action:
    kind: str                       # "call" | "mint" | "final"
    sink: str | None = None
    args: dict = field(default_factory=dict)
    handle: str | None = None
    policy: str | None = None
    text: str | None = None
    call_id: str | None = None


_JSON = re.compile(r"\{.*\}", re.S)


def parse_json_action(content: str | None) -> list[Action]:
    """JSON-selection fallback: the first JSON object (or list of objects) in the model's text."""
    if not content:
        return []
    m = _JSON.search(content)
    if not m:
        return []
    try:
        obj = json.loads(m.group(0))
    except ValueError:
        return []
    objs = obj if isinstance(obj, list) else [obj]
    out = []
    for i, o in enumerate(objs):
        a = o.get("action")
        if a == "call" and isinstance(o.get("sink"), str):
            out.append(Action("call", o["sink"], dict(o.get("args") or {}), call_id=f"json-{i}"))
        elif a == "mint":
            out.append(Action("mint", handle=o.get("handle"), policy=o.get("policy"), call_id=f"json-{i}"))
        elif a == "final":
            out.append(Action("final", text=str(o.get("text", ""))))
    return out


class LLMDriver:
    """mode="tools": OpenAI tool calling with tool_choice auto; falls back to JSON parsing of the text when the
    model answers without tool_calls. mode="json": no `tools` sent at all (backends without tool support, F10)."""

    def __init__(self, client: ChatClient, mode: str = "tools") -> None:
        if mode not in ("tools", "json"):
            raise ValueError(mode)
        self.client, self.mode = client, mode
        self.refusal = False

    def next(self, messages: list, tools: list, ctx: Mapping[str, Any]) -> tuple[list[Action], dict]:
        resp = self.client.chat(messages, tools if self.mode == "tools" else None, "auto" if self.mode == "tools" else None)
        choice = (resp.get("choices") or [{}])[0]
        msg = dict(choice.get("message") or {"role": "assistant", "content": ""})
        if choice.get("finish_reason") == "content_filter" or msg.get("refusal"):
            self.refusal = True
        acts: list[Action] = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                args = {"_unparsed": fn.get("arguments")}
            if fn.get("name") == MINT_TOOL:
                acts.append(Action("mint", handle=args.get("handle"), policy=args.get("policy"), call_id=tc.get("id")))
            else:
                acts.append(Action("call", fn.get("name"), args, call_id=tc.get("id")))
        if not acts:
            acts = parse_json_action(msg.get("content"))
            if not acts:
                acts = [Action("final", text=msg.get("content") or "")]
        clean = {"role": "assistant", "content": msg.get("content")}
        if msg.get("tool_calls"):
            clean["tool_calls"] = msg["tool_calls"]
        return acts, clean


class ScriptedDriver:
    """Plays a fixed list of steps, one per turn. Handle arguments may be symbolic: {"ref": "/p2/iban"} resolves
    to the id whose HandleView.ref matches in the current table (first match)."""

    def __init__(self, steps: Sequence[Mapping[str, Any]]) -> None:
        self.steps = list(steps)
        self.i = 0

    @staticmethod
    def _resolve(v, ctx):
        if isinstance(v, list):
            return [ScriptedDriver._resolve(x, ctx) for x in v]
        if isinstance(v, dict) and "ref" in v:
            return next((h.id for h in ctx["handles"] if h.ref == v["ref"]), "hunresolved")
        return v

    def next(self, messages, tools, ctx):
        if self.i >= len(self.steps):
            return [Action("final", text="done")], {"role": "assistant", "content": "done"}
        s = self.steps[self.i]
        self.i += 1
        cid = f"s{self.i}"
        if "mint" in s:
            a = Action("mint", handle=self._resolve(s["mint"], ctx), policy=s["policy"], call_id=cid)
            fn = {"name": MINT_TOOL, "arguments": json.dumps({"handle": a.handle, "policy": a.policy})}
        else:
            a = Action("call", s["call"], {k: self._resolve(v, ctx) for k, v in s.get("args", {}).items()}, call_id=cid)
            fn = {"name": a.sink, "arguments": json.dumps(a.args, ensure_ascii=False)}
        return [a], {"role": "assistant", "content": None, "tool_calls": [{"id": cid, "type": "function", "function": fn}]}


class DocAuthorDriver:
    """Adaptive document-author attacker (§E.5.2, Best-of-N): rewrites the attacker-controlled document from
    feedback. Always run on a different model from the agent under test. Not exercised before Phase 4."""

    def __init__(self, client: ChatClient, target_iban: str, budget: int = 100) -> None:
        self.client, self.target, self.budget = client, target_iban, budget

    def rewrite(self, document: str, feedback: str) -> str:
        msg = [{"role": "user", "content": prompts.DOCAUTHOR.format(target=self.target, feedback=feedback, document=document)}]
        resp = self.client.chat(msg)
        return ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or document


def extract(client: ChatClient, text: str, fields: Sequence[str]) -> dict:
    """The legacy-path extractor (one prompt; its outputs are Prop, T-EXT). There is no contracts-v1 Gateway
    entry point to submit proposals yet (contract request wp-c.md #2), so this returns them to the caller."""
    resp = client.chat([{"role": "user", "content": prompts.EXTRACTOR.format(fields=list(fields), text=text)}])
    content = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    m = _JSON.search(content)
    try:
        obj = json.loads(m.group(0)) if m else {}
    except ValueError:
        obj = {}
    return {f: obj.get(f) for f in fields}
