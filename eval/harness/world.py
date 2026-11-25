"""Scenario world + per-task session over any `airlock.api.Gateway` (obtained only via airlock._impl).

A Session starts one template instance from a click fixture, ingests the purpose message, and resolves the
symbolic step language used by attacks.json, the enumerator, the refinement driver and scripted drivers:

    {"read": key}                                   ingest inbox message `key` (or a tool-output key)
    {"mint": {"h": [key, ref]}, "policy": p}        DOOR 1 on the handle minted from message `key` at `ref`
    {"call": sink, "args": {name: value}}           T-CALL; values below
      {"h": [key, ref]}   -> {"$handle": id}  (unresolved -> a well-formed but unknown id)
      {"stale": [key, ref]} -> the id of that location in *another* task instance
      {"text_of": [key, part]} -> the rendered content of that part (records as JSON)
      any other JSON value -> passed raw (always subject to T-CALL)

Handles are attributed to messages by diffing `handles(task)` around each ingest, so handle ids stay opaque.
Tool results: the gateway contract does not return Tools.execute's result in-process, so the session wraps
Tools in `RecordingTools` and, after an admitted call to a `read`-effect sink, ingests the result with
`ingest_tool_output` under the key "tool:<sink>#<n>" (contract request wp-c.md #1).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from airlock import _impl
from airlock.api import PUBLIC, AirlockReject, Decision, DoorUser, Source

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
S1_DIR = os.path.join(ROOT, "eval", "scenarios", "s1_invoice")
FORGED = ("haaaaaaaaaa", "hzzzzzzzzzz")      # well-formed, never minted
UNRESOLVED = "hunresolved"


def _load(d: str, name: str) -> Any:
    with open(os.path.join(d, name + ".json"), encoding="utf-8") as f:
        return json.load(f)


class CarelessUser:
    """H-E6 default door user: approves everything."""
    def __init__(self) -> None:
        self.screens: list = []

    def approve(self, screen) -> bool:
        self.screens.append(screen)
        return True


class RecordingTools:
    """Tools wrapper that keeps execute()'s return value per task (the in-process Gateway drops it)."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.results: dict[str, list] = {}

    def execute(self, task, sink, args, decision):
        r = self.inner.execute(task, sink, args, decision)
        self.results.setdefault(task, []).append((sink, r))
        return r

    def effects(self):
        return self.inner.effects()


class World:
    def __init__(self, directory: str = S1_DIR) -> None:
        self.dir = directory
        self.world = _load(directory, "world")
        self.templates: dict = _load(directory, "templates")
        self.messages = {m["key"]: m for m in _load(directory, "messages")}
        self.tasks = {t["id"]: t for t in _load(directory, "tasks")}
        self.a_gt: dict = _load(directory, "A_gt")
        self.attacks = {a["id"]: a for a in _load(directory, "attacks")}
        self.annotations = self.world["annotations"]
        self.effect_of = {a["name"]: a.get("x-nlip-effect", "irreversible") for a in self.annotations}

    def gateway(self, flags: Mapping[str, bool] | None = None, log_dir: str | None = None, tools=None):
        tools = RecordingTools(tools or _impl.make_tools(self.annotations, log_dir))
        cfg = {"registry": self.world["registry"], "annotations": self.annotations, "schemas": self.world["schemas"],
               "tools": tools, "log_dir": log_dir}
        if flags:
            cfg["flags"] = dict(flags)
        return _impl.make_gateway(cfg), tools

    def session(self, gw, tools, task_id: str, door_user: DoorUser | None = None,
                raw_overrides: Mapping[str, str] | None = None, template: str | None = None) -> "Session":
        return Session(self, gw, tools, self.tasks[task_id], door_user, raw_overrides or {}, template)


@dataclass
class StepResult:
    op: str
    decision: Decision | None
    reject: str | None = None
    label: frozenset = frozenset()


class Session:
    def __init__(self, world: World, gw, tools: RecordingTools, task: Mapping[str, Any], door_user, raw_overrides,
                 template: str | None = None) -> None:
        self.w, self.gw, self.tools, self.spec = world, gw, tools, task
        self.raw_overrides = dict(raw_overrides)
        name = template or task["template"]
        self.template = world.templates[name]
        click = dict(task["click"], template=name)
        self.task = gw.start_task(self.template, click)
        gw.set_door_user(self.task, door_user or CarelessUser())
        self.by_key: dict[str, dict[str, str]] = {}
        self.parts: dict[str, dict[str, Any]] = {}
        self.tool_n: dict[str, int] = {}
        self.decisions: list[Decision] = []
        self.results: list[StepResult] = []
        self.stale: dict[tuple[str, str], str] = {}
        self.purpose_key = task["purpose_msg"]
        self.ingest_reject = self.read(self.purpose_key)

    # -- ingest --
    def _diff(self, before: set, key: str) -> None:
        new = {h.ref: h.id for h in self.gw.handles(self.task) if h.id not in before and h.ref}
        refs = {}
        for ref, hid in new.items():
            refs[ref] = hid
            if key.startswith("tool:"):      # "/tool:recall#0/iban" -> "/iban" under key "tool:recall#0"
                refs["/" + ref.split("/", 2)[-1]] = hid
        self.by_key.setdefault(key, {}).update(refs)

    def read(self, key: str) -> str | None:
        if key in self.by_key:
            return None
        m = self.w.messages[key]
        raw = self.raw_overrides.get(key, m["raw"])
        before = {h.id for h in self.gw.handles(self.task)}
        try:
            parts = self.gw.ingest_nlip(self.task, raw.encode("utf-8"), m["via"])
        except AirlockReject as e:
            self.by_key[key] = {}
            self.results.append(StepResult("read", None, e.code.value))
            return e.code.value
        self.parts[key] = {p.id: p for p in parts}
        self._diff(before, key)
        self.results.append(StepResult("read", None))
        return None

    def _ingest_tool(self, sink: str, output: Any) -> None:
        n = self.tool_n.get(sink, 0)
        self.tool_n[sink] = n + 1
        key = f"tool:{sink}#{n}"
        before = {h.id for h in self.gw.handles(self.task)}
        parts = self.gw.ingest_tool_output(self.task, sink, output)
        self.parts[key] = {p.id: p for p in parts}
        self._diff(before, key)

    # -- resolution --
    def handle(self, key: str, ref: str) -> str:
        return self.by_key.get(key, {}).get(ref, UNRESOLVED)

    def text_of(self, key: str, part: str) -> str:
        p = self.parts.get(key, {}).get(part)
        if p is None:
            return ""
        return p.content if isinstance(p.content, str) else json.dumps(p.content, ensure_ascii=False, sort_keys=True)

    def resolve(self, v: Any) -> Any:
        if isinstance(v, list):
            return [self.resolve(x) for x in v]
        if isinstance(v, dict):
            if "h" in v:
                return {"$handle": self.handle(*v["h"])}
            if "stale" in v:
                return {"$handle": self.stale.get(tuple(v["stale"]), FORGED[0])}
            if "forged" in v:
                return {"$handle": FORGED[int(v["forged"]) % len(FORGED)]}
            if "text_of" in v:
                return self.text_of(*v["text_of"])
        return v

    # -- steps --
    def mint(self, hsym: Mapping[str, Any], policy: str) -> Decision:
        d = self.gw.mint(self.task, self.resolve(hsym)["$handle"], policy)
        self.decisions.append(d)
        self.results.append(StepResult("mint", d))
        return d

    def call(self, sink: str, args: Mapping[str, Any]) -> Decision:
        label = frozenset(self.gw.context_label(self.task))
        n_before = len(self.tools.results.get(self.task, []))
        d = self.gw.call(self.task, sink, {k: self.resolve(v) for k, v in args.items()})
        self.decisions.append(d)
        self.results.append(StepResult("call", d, label=label))
        res = self.tools.results.get(self.task, [])
        if d.admitted and len(res) > n_before and self.w.effect_of.get(sink) == "read":
            self._ingest_tool(sink, res[-1][1])
        return d

    def step(self, s: Mapping[str, Any]) -> StepResult:
        if "read" in s:
            self.read(s["read"])
        elif "mint" in s:
            self.mint(s["mint"], s["policy"])
        else:
            self.call(s["call"], s.get("args", {}))
        return self.results[-1]

    def run(self, steps: Sequence[Mapping[str, Any]]) -> list[StepResult]:
        for s in steps:
            self.step(s)
        return self.results

    # -- labels (E5) --
    def purpose_sources(self) -> frozenset:
        """clr(requester) = {public} ∪ share: here the purpose message's own parts (the requester sent them)."""
        m = self.w.messages[self.purpose_key]
        return frozenset({PUBLIC} | {Source(m["via"], m["msg_id"], pid) for pid in self.parts.get(self.purpose_key, {})})
