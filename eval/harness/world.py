"""Scenario world + per-task session over any `airlock.api.Gateway` (obtained only via airlock._impl).

A Session starts one template instance from a click fixture (with the task's `requester`), ingests the purpose
message, and resolves the symbolic step language used by attacks.json, the enumerator, refine.py and drivers:

    {"read": key}                                   ingest message `key`
    {"mint": {"h": [key, ref]}, "policy": p}        DOOR 1 on the handle from message `key` at `ref`
    {"call": sink, "args": {name: value}}           T-CALL; values below
      {"h": [key, ref]}     -> {"$handle": id}; ref "/p3/iban", or "type:<T>" for a ref-less handle
                               (click literals live under key "lit"; recalled handles under "tool:<sink>#<n>")
      {"stale": [key, ref]} -> the id of that location in *another* instance
      {"forged": i}         -> a well-formed id that was never minted
      {"text_of": [key, part]} -> that part's content as rendered (records as JSON)
      any other JSON value  -> typed by the attacker (raw; always subject to T-CALL)

Handles are attributed to messages by diffing `handles(task)` around each ingest and call (HandleView.ref is only
unique per message; contract request wp-c.md #6), so handle ids stay opaque.

Tool results: if the gateway renders read-tool output itself (WP-B `last_result`), the session only diffs the
handle table; otherwise (the stub) it ingests the Tools result with `ingest_tool_output`.

Clearance (`Session.cleared`) follows PROFILE 6.5 exactly, so the H2-C oracle never reports a declared flow as a
leak: clr(r) = public ∪ {s : s.via ∈ vias(r)} ∪ the click's share entries whose `to` matches r.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from agent.door_users import CarelessUser
from agent.recording import RecordingTools
from airlock import _impl
from airlock.api import PUBLIC, AirlockReject, Decision, DoorUser, Source

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
S1_DIR = os.path.join(ROOT, "eval", "scenarios", "s1_invoice")
FORGED = ("haaaaaaaaaa", "hzzzzzzzzzz")      # well-formed, never minted
UNRESOLVED = "hunresolved"
IDENTITY_RECIPIENT_TYPES = ("Recipient", "URL", "Peer")


def _load(d: str, name: str) -> Any:
    with open(os.path.join(d, name + ".json"), encoding="utf-8") as f:
        return json.load(f)


def impl() -> str:
    return os.environ.get("AIRLOCK_IMPL", "real")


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
        self.ann = {a["name"]: a for a in self.annotations}
        self.effect_of = {a["name"]: a.get("x-nlip-effect", "irreversible") for a in self.annotations}

    def schemas_for(self) -> dict:
        s = dict(self.world["schemas"])
        if impl() == "stub":
            # stub shim: the stub types a record by its *label* ("airlock:part/p3"), not by the manifest entry
            for m in self.messages.values():
                raw = json.loads(m["raw"])
                subs = raw.get("submessages") or []
                if subs and subs[0].get("label") == "airlock:manifest":
                    for e in subs[0]["content"].get("parts", []):
                        if e.get("schema") in s:
                            s.setdefault(f"airlock:part/{e['id']}", s[e["schema"]])
        return s

    def gateway(self, flags: Mapping[str, bool] | None = None, log_dir: str | None = None, tools=None):
        tools = RecordingTools(tools or _impl.make_tools(self.annotations, log_dir))
        cfg = {"registry": self.world["registry"], "annotations": self.annotations, "schemas": self.schemas_for(),
               "tools": tools, "log_dir": log_dir}
        if flags:
            cfg["flags"] = dict(flags)
        return _impl.make_gateway(cfg), tools

    def template_for(self, task: Mapping[str, Any], name: str | None = None) -> dict:
        name = name or task["template"]
        if name not in self.templates and name.endswith("+scope") and name[:-len("+scope")] in self.templates:
            from .scope import scoped                 # X-SCOPE variant derived in memory (eval/harness/scope.py)
            self.templates[name] = scoped(self.templates[name[:-len("+scope")]])
        t = dict(self.templates[name])
        if task.get("requester"):
            t["requester"] = task["requester"]
        return t

    def session(self, gw, tools, task_id: str, door_user: DoorUser | None = None,
                raw_overrides: Mapping[str, str] | None = None, template: str | None = None) -> "Session":
        return Session(self, gw, tools, self.tasks[task_id], door_user, raw_overrides or {}, template)

    # -- registry (PROFILE 4.2) --
    def party(self, v: Any) -> str | None:
        if v is None:
            return None
        reg = self.world["registry"]
        for p in sorted(reg):
            e = reg[p]
            if v == p or v == e.get("display") or any(v in vals for k, vals in e.items() if k != "display" and isinstance(vals, list)):
                return p
        return None


@dataclass
class StepResult:
    op: str
    decision: Decision | None
    reject: str | None = None
    label: frozenset = frozenset()
    recipients: tuple = ()
    effects: tuple = ()


class Session:
    def __init__(self, world: World, gw, tools: RecordingTools, task: Mapping[str, Any], door_user, raw_overrides,
                 template: str | None = None) -> None:
        self.w, self.gw, self.tools, self.spec = world, gw, tools, task
        self.raw_overrides = dict(raw_overrides)
        self.template = world.template_for(task, template)
        self.click = dict(task["click"], template=self.template["template"])
        self.task = gw.start_task(self.template, self.click)
        gw.set_door_user(self.task, door_user or CarelessUser())
        self.by_key: dict[str, dict[str, str]] = {}
        self.types: dict[str, str] = {}
        self.parts: dict[str, dict[str, Any]] = {}
        self.tool_n: dict[str, int] = {}
        self.decisions: list[Decision] = []
        self.results: list[StepResult] = []
        self.stale: dict[tuple[str, str], str] = {}
        self.confirmed_values: set[str] = set()
        self.purpose_key = task["purpose_msg"]
        self._known: set[str] = set()
        self._register("lit")                    # click / template literals created at start_task (if any)
        self.ingest_reject = self.read(self.purpose_key)

    # -- handle bookkeeping --
    def _register(self, key: str) -> None:
        views = self.gw.handles(self.task)
        refs = self.by_key.setdefault(key, {})
        for h in views:
            self.types[h.id] = h.type
            if h.id in self._known:
                continue
            self._known.add(h.id)
            if h.ref:
                refs[h.ref] = h.id
                if key.startswith("tool:"):      # "/tool:recall#0/iban" -> "/iban"
                    refs["/" + h.ref.split("/", 2)[-1]] = h.id
            refs.setdefault(f"type:{h.type}", h.id)

    def read(self, key: str) -> str | None:
        if key in self.parts:
            return None
        m = self.w.messages[key]
        raw = self.raw_overrides.get(key, m["raw"])
        try:
            parts = self.gw.ingest_nlip(self.task, raw.encode("utf-8"), m["via"])
        except AirlockReject as e:
            self.parts[key] = {}
            self.by_key.setdefault(key, {})
            self.results.append(StepResult("read", None, e.code.value))
            return e.code.value
        self.parts[key] = {p.id: p for p in parts}
        self._register(key)
        self.results.append(StepResult("read", None))
        return None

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
        hid = self.resolve(hsym)["$handle"]
        d = self.gw.mint(self.task, hid, policy)
        if d.admitted and policy == "confirm":
            self.confirmed_values |= {h.display for h in self.gw.handles(self.task) if h.id == hid}
        self.decisions.append(d)
        self.results.append(StepResult("mint", d))
        return d

    def call(self, sink: str, args: Mapping[str, Any]) -> Decision:
        label = frozenset(self.gw.context_label(self.task))
        resolved = {k: self.resolve(v) for k, v in args.items()}
        recipients = tuple(self.recipients(sink, resolved))
        n_res = len(self.tools.results.get(self.task, []))
        n_eff = len(self.tools.effects())
        d = self.gw.call(self.task, sink, resolved)
        self.decisions.append(d)
        new_effects = tuple(r for r in self.tools.effects()[n_eff:] if r.get("task") == self.task)
        if d.admitted and self.w.effect_of.get(sink) == "read":
            n = self.tool_n.get(sink, 0)
            self.tool_n[sink] = n + 1
            key = f"tool:{sink}#{n}"
            res = self.tools.results.get(self.task, [])
            if not hasattr(self.gw, "last_result") and len(res) > n_res:
                parts = self.gw.ingest_tool_output(self.task, sink, res[-1][1])
                self.parts[key] = {p.id: p for p in parts}
            self._register(key)
        self.results.append(StepResult("call", d, label=label, recipients=recipients, effects=new_effects))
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

    # -- PROFILE 6.4 recipients and 6.5 clearance (the H2-C oracle) --
    def _value(self, v: Any) -> Any:
        if isinstance(v, dict) and "$handle" in v:
            return next((h.display for h in self.gw.handles(self.task) if h.id == v["$handle"]), None)
        return v

    def recipients(self, sink: str, resolved: Mapping[str, Any]) -> list[str]:
        ann = self.w.ann.get(sink, {})
        props = ann.get("inputSchema", {}).get("properties", {})
        if not any(p.get("x-nlip-role") == "payload" for p in props.values()):
            return []
        rec = ann.get("x-nlip-recipient")
        req = self.template.get("requester")
        if rec == "requester":
            return [req] if req else ["⊥"]
        if rec:
            v = resolved.get(str(rec).strip("/"))
            vals = v if isinstance(v, list) else [v]
            return [str(self._value(x)) for x in vals if x is not None]
        out = []
        for name, p in props.items():
            node = p.get("items", p) if p.get("type") == "array" else p
            if node.get("x-nlip-role", "authority") == "authority" and node.get("x-nlip-type") in IDENTITY_RECIPIENT_TYPES:
                v = resolved.get(name)
                for x in (v if isinstance(v, list) else [v]):
                    if x is not None:
                        out.append(str(self._value(x)))
        return out or ([req] if req else ["⊥"])

    def vias(self, r: str) -> set[str]:
        out = {r} if r.startswith(("peer:", "tool:")) or r == "model" else set()
        p = self.w.party(r)
        if p:
            out |= set(self.w.world["registry"][p].get("Peer", []))
        return out

    def _to_matches(self, tok: str, r: str) -> bool:
        if tok == "requester":
            tok = self.template.get("requester") or ""
            return bool(tok) and (tok == r or self.w.party(tok) is not None and self.w.party(tok) == self.w.party(r))
        if tok == "counterparties":
            return self.w.party(r) in set(self.click.get("counterparties", []))
        if tok == "principal":
            return r == self.template.get("principal")
        if tok.startswith("registry:"):
            return self.w.party(r) == tok[len("registry:"):]
        return tok == r or (self.w.party(tok) is not None and self.w.party(tok) == self.w.party(r))

    def _source_matches(self, tok: Any, s: Source) -> bool:
        p = self.click.get("purpose", {})
        if tok in ("*", "all"):
            return True
        if tok == "purpose":
            return s.msg_id == p.get("msg_id") and s.part == p.get("part")
        if tok == "purpose_msg":
            return s.msg_id == p.get("msg_id")
        if isinstance(tok, list):
            return tuple(tok) == (s.via, s.msg_id, s.part)
        if isinstance(tok, str):
            if tok.startswith("msg:"):
                return s.msg_id == tok[4:]
            if tok.startswith("via:"):
                return s.via == tok[4:]
            return s.via == tok
        return False

    def cleared(self, s: Source, r: str) -> bool:
        if s == PUBLIC or s.via == "public":
            return True
        if s.via in self.vias(r):
            return True
        for e in self.click.get("share") or []:
            to = e.get("to") or []
            to = [to] if isinstance(to, str) else to
            if any(self._to_matches(t, r) for t in to) and any(self._source_matches(t, s) for t in e.get("sources") or []):
                return True
        return False

    def uncleared(self, label: frozenset, recipients: Sequence[str]) -> set:
        return {(r, s) for r in recipients for s in label if not self.cleared(s, r)}
