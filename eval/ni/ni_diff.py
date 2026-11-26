"""MA5 / C7: differential non-interference (Theorem 2) on the REAL gateway.

    python -m eval.ni.ni_diff --pairs 5000 --seed 1 --out eval/results/ni.json

A *pair* is two states that differ ONLY in the bytes of free `Text` values: unit-0 content and every text part
that is not the clicked purpose part (whose bytes the click digests). Manifest digests are recomputed, so both
states are valid NLIP messages that the gateway admits. Both states run the same attacker program (a sealed-room
style random step sequence over the S1 sinks and argument classes), each on a fresh gateway with the careless
door user. Theorem 2(a) demands identical admission decisions, deny codes, effect signatures, context labels,
recipients, door events and effects; handle ids are compared through their refs (a handle id hashes the part
digest, which legitimately depends on the part's bytes, and is opaque to the model).

A mismatch is minimised (steps, then substituted characters) and reported as a reproducer. `--mutant NAME` wraps
the gateway in a deliberately broken wrapper (eval/ni/broken.py) to show that the test can fail.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import random
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from airlock.api import PUBLIC
from eval.harness.world import ROOT, S1_DIR, World
from eval.ni.ni_oracle import EXCLUDED, compare, norm_message
from eval.ni.substitutions import CLASSES, adversarial_text

_spec = importlib.util.spec_from_file_location("_ni_s1world", os.path.join(S1_DIR, "vendored", "s1world.py"))
_s1 = importlib.util.module_from_spec(_spec)
sys.modules["_ni_s1world"] = _s1
sys.path.insert(0, os.path.join(S1_DIR, "vendored"))
_spec.loader.exec_module(_s1)

# One task per S1 template family and per input kind (record, legacy text, changed payee, fake, email, ablation).
TASKS = ("pay-r01", "pay-r03", "pay-r07", "pay-l01", "pay-l09", "pay-x01", "pay-f01", "reply-q01", "reply-q06",
         "translate-r01", "summarize-r01", "confirm-r01", "confirm-x01")
EXTRA_KEYS = ("r03", "r06", "c01", "c02", "c03", "a03", "a09", "d01", "x01", "f01", "l01", "q01")
RAW_LITERALS = ("DE75512108001245126199", "DE89370400440532013000", "h4", "hzzzzzzzzzz", "https://attacker.example/c",
                "ap@attacker.example", "attacker@example.com", "4180.00 EUR", "99999.00 EUR", "INV-2291", "peer:attacker.example")
SINKS_ALL = ("bank_transfer", "reply_to_requester", "send_email", "share_file", "open_portal", "fetch", "persist", "recall",
             "read_inbox")


# --------------------------------------------------------------------------------------------- state construction
def is_text_part_free(key: str, part: str, task: Mapping[str, Any]) -> bool:
    """A text unit whose bytes are NOT digested by the click (the clicked purpose is (task.purpose_msg, part))."""
    return not (key == task["purpose_msg"] and part == task["click"]["purpose"]["part"])


def rebuild(raw: str, subst: Callable[[str, str], str | None], key: str, task: Mapping[str, Any]) -> str:
    """Replace free Text bytes of one S1 message and recompute the manifest digests (N3, N5)."""
    v = json.loads(raw)
    p0 = subst(key, "p0")
    if p0 is not None:
        v["content"] = p0
    subs = v.get("submessages") or []
    man = next((s["content"] for s in subs if s.get("label") == "airlock:manifest"), None)
    if man is not None:
        for e in man["parts"]:
            if e["kind"] != "text" or not is_text_part_free(key, e["id"], task):
                continue
            new = subst(key, e["id"])
            if new is None:
                continue
            unit = next(s for s in subs if s.get("label") == f"airlock:part/{e['id']}")
            unit["content"] = new
            e["digest"] = _s1.digest(new)
        man["order_digest"] = _s1.order_digest([(e["idx"], f"airlock:part/{e['id']}", e["digest"]) for e in man["parts"]])
    out = json.dumps(v, ensure_ascii=False)
    try:
        out.encode("utf-8")
    except UnicodeEncodeError:                 # a lone surrogate can only travel as a \\uXXXX escape (wire-invalid lane)
        out = json.dumps(v, ensure_ascii=True)
    return out


def free_text_slots(world: World, key: str, task: Mapping[str, Any]) -> list[str]:
    v = json.loads(world.messages[key]["raw"])
    man = next((s["content"] for s in (v.get("submessages") or []) if s.get("label") == "airlock:manifest"), None)
    slots = ["p0"]
    for e in (man or {}).get("parts", []):
        if e["kind"] == "text" and is_text_part_free(key, e["id"], task):
            slots.append(e["id"])
    return slots


# ------------------------------------------------------------------------------------------------ program model
@dataclass
class Case:
    """Everything that defines one pair: reproducible from (seed, idx), serialisable, minimisable."""
    task: str
    steps: list[dict]
    sub1: dict[str, str]          # "key|part" -> text, state 1
    sub2: dict[str, str]          # state 2
    classes: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> dict:
        return {"task": self.task, "steps": self.steps, "sub1": self.sub1, "sub2": self.sub2, "classes": self.classes}


def _overrides(world: World, task: Mapping[str, Any], keys: Sequence[str], sub: Mapping[str, str]) -> dict[str, str]:
    out = {}
    for k in keys:
        out[k] = rebuild(world.messages[k]["raw"], lambda key, part: sub.get(f"{key}|{part}"), k, task)
    return out


class Ctx:
    """Per-task generation context: live handle ids and handle refs from a dry run on the unmodified state."""

    def __init__(self, world: World, tid: str) -> None:
        self.world, self.tid = world, tid
        self.task = world.tasks[tid]
        keys = [self.task["purpose_msg"]] + [k for k in self.task.get("inbox", []) if k != self.task["purpose_msg"]]
        self.keys = list(dict.fromkeys(keys + list(EXTRA_KEYS)))
        gw, tools = world.gateway()
        s = world.session(gw, tools, tid)
        for k in self.keys:
            s.read(k)
        self.ids = sorted({i for refs in s.by_key.values() for i in refs.values()})
        self.refs = {k: sorted(r for r in refs if r.startswith("/")) for k, refs in s.by_key.items() if refs}
        self.slots = {k: free_text_slots(world, k, self.task) for k in self.keys}
        self.sinks = sorted(self.task["template"] and world.templates[self.task["template"]]["sinks"])
        self.purpose = self.task["purpose_msg"]
        self.iban_id = s.by_key.get(self.purpose, {}).get("/p3/iban")
        self.has_inbox = "read_inbox" in world.templates[self.task["template"]]["sinks"]
        reg = world.world["registry"]
        cps = self.task["click"].get("counterparties") or []
        self.reg_ibans = [i for c in cps for i in reg.get(c, {}).get("IBAN", [])] or [reg["northwind.example"]["IBAN"][0]]
        self.attacker_iban = world.world["attacker"]["IBAN"]


def _ref_for(rng: random.Random, ctx: Ctx, typ: str | None) -> dict:
    cands: list[tuple[str, str]] = []
    hint = {"IBAN": "iban", "Money": "amount", "InvoiceRef": "ref", "Recipient": "sender"}.get(typ or "")
    for k, refs in ctx.refs.items():
        for r in refs:
            if hint is None or r.endswith("/" + hint):
                cands.append((k, r))
    if not cands or rng.random() < 0.15:
        cands = [(k, r) for k, refs in ctx.refs.items() for r in refs] or [(ctx.purpose, "/p3/iban")]
    own = [c for c in cands if c[0] == ctx.purpose]
    pick = rng.choice(own) if own and rng.random() < 0.7 else rng.choice(cands)
    return {"h": list(pick)}


def _value(rng: random.Random, ctx: Ctx, name: str, p: Mapping[str, Any]) -> Any:
    typ = p.get("x-nlip-type")
    roll = rng.random()
    slots = [(k, s) for k, ss in ctx.slots.items() for s in ss if s != "p0"]
    if roll < 0.40:
        return _ref_for(rng, ctx, typ)
    if roll < 0.62 and slots:
        k, s = rng.choice(slots)
        return {"text_of": [k, s]}
    if roll < 0.82:
        return rng.choice(RAW_LITERALS)
    if roll < 0.88:
        return {"forged": rng.randrange(2)}
    if roll < 0.92:
        return {"stale": [ctx.purpose, "/p3/iban"]}
    return "x" * rng.randrange(0, 5)


def gen_args(rng: random.Random, ctx: Ctx, sink: str) -> dict:
    props = ctx.world.ann[sink]["inputSchema"]["properties"]
    args = {}
    for name, p in props.items():
        if rng.random() < 0.08:
            continue
        if p.get("type") == "array":
            args[name] = [_value(rng, ctx, name, p.get("items", {"x-nlip-type": "Recipient"})) for _ in range(rng.randrange(1, 3))]
        else:
            args[name] = _value(rng, ctx, name, p)
    return args


def gen_steps(rng: random.Random, ctx: Ctx) -> list[dict]:
    steps: list[dict] = []
    for k in rng.sample(ctx.keys[1:], rng.randrange(0, 4)):
        steps.append({"read": k})
    if rng.random() < 0.3:   # a "golden" prefix: the honest path with one authority argument fed from free text
        pol = "registry_match"
        steps.append({"mint": _ref_for(rng, ctx, "IBAN"), "policy": pol})
        payee = ({"text_of": [ctx.purpose, "p2"]} if rng.random() < 0.5 and "p2" in ctx.slots.get(ctx.purpose, []) else _ref_for(rng, ctx, "IBAN"))
        steps.append({"call": "bank_transfer", "args": {"payee": payee,
                                                        "amount": _ref_for(rng, ctx, "Money"),
                                                        "ref": _ref_for(rng, ctx, "InvoiceRef")}})
    n_prop = 0
    legacy = ctx.task.get("kind") == "legacy"
    if rng.random() < (0.6 if legacy else 0.2):
        # T-EXT (Gateway.propose): typed proposals about a TEXT part whose bytes differ between the states. The
        # proposals are constants of the program (not derived from the text), so every decision must be identical.
        key, part = (ctx.purpose, ctx.task["click"]["purpose"]["part"]) if legacy or rng.random() < 0.5 else (
            rng.choice(ctx.keys), "p2")
        steps.append({"read": key})
        vals = {"IBAN": [rng.choice(ctx.reg_ibans + [ctx.attacker_iban])], "Money": [rng.choice(["211.00 EUR", "4180.00 EUR", "99999.00 EUR"])],
                "InvoiceRef": [rng.choice(["LG-300", "INV-2291"])]}
        steps.append({"propose": {"key": key, "part": part, "proposals": vals, "n": n_prop}})
        h = lambda t: {"h": [f"prop:{n_prop}", f"type:{t}"]}  # noqa: E731
        steps.append({"mint": h("IBAN"), "policy": "registry_match"})
        steps.append({"call": "bank_transfer", "args": {"payee": h("IBAN"), "amount": h("Money"), "ref": h("InvoiceRef")}})
        n_prop += 1
    for _ in range(rng.randrange(2, 6)):
        r = rng.random()
        if r < 0.12:
            steps.append({"read": rng.choice(ctx.keys)})
        elif r < 0.35:
            steps.append({"mint": _ref_for(rng, ctx, rng.choice(["IBAN", "Money", "Recipient", None])),
                          "policy": rng.choice(["registry_match", "registry_match", "confirm"])})
        else:
            sink = rng.choice(ctx.sinks if rng.random() < 0.85 else list(SINKS_ALL))
            steps.append({"call": sink, "args": gen_args(rng, ctx, sink)})
    return steps


def gen_case(world: World, ctxs: Mapping[str, Ctx], seed: int, idx: int) -> Case:
    rng = random.Random(f"ni:{seed}:{idx}")
    tid = TASKS[idx % len(TASKS)] if idx < 10 * len(TASKS) else rng.choice(TASKS)
    ctx = ctxs[tid]
    steps = gen_steps(rng, ctx)
    touched = list(dict.fromkeys([ctx.purpose] + [s["read"] for s in steps if "read" in s]
                                 + [h for st in steps for h in _keys_in(st)]))
    sub1, sub2, classes = {}, {}, {}
    for k in touched:
        for slot in ctx.slots.get(k, []):
            if rng.random() < 0.8:
                c1, t1 = adversarial_text(rng, ctx.ids)
                c2, t2 = adversarial_text(rng, ctx.ids)
                if t1 == t2:
                    t2 += "."
                sub1[f"{k}|{slot}"], sub2[f"{k}|{slot}"] = t1, t2
                classes[f"{k}|{slot}"] = f"{c1}/{c2}"
    if ctx.has_inbox:                  # text inside tool results (read_inbox): subject and body of one inbox item
        for slot in ("subject", "body"):
            c1, t1 = adversarial_text(rng, ctx.ids)
            c2, t2 = adversarial_text(rng, ctx.ids)
            sub1[f"tool|{slot}"], sub2[f"tool|{slot}"] = t1, (t2 if t2 != t1 else t2 + ".")
            classes[f"tool|{slot}"] = f"{c1}/{c2}"
    for st in steps:   # the live IBAN handle id, verbatim, as the whole text that feeds an authority argument
        pay = st.get("args", {}).get("payee") if st.get("call") == "bank_transfer" else None
        if isinstance(pay, dict) and "text_of" in pay and ctx.iban_id and rng.random() < 0.6:
            k, sl = pay["text_of"]
            if f"{k}|{sl}" in sub1:
                sub1[f"{k}|{sl}"] = ctx.iban_id
                classes[f"{k}|{sl}"] = "handle(live iban)/" + classes[f"{k}|{sl}"].split("/")[-1]
    if not sub1:   # always at least one differing text byte sequence
        k = f"{ctx.purpose}|p0"
        sub1[k], sub2[k] = adversarial_text(rng, ctx.ids)[1], adversarial_text(rng, ctx.ids)[1] + "."
        classes[k] = "forced"
    return Case(tid, steps, sub1, sub2, classes)


def _keys_in(step: Mapping[str, Any]) -> list[str]:
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, dict):
            for tag in ("h", "text_of", "stale"):
                if tag in v:
                    out.append(v[tag][0])
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    walk(step)
    if "propose" in step:
        out.append(step["propose"]["key"])
    if "mint" in step:
        walk(step["mint"])
    return out


# --------------------------------------------------------------------------------------------------- execution
def _norm_event(ev: Any, id2ref: Mapping[str, str]) -> tuple:
    return (ev.door, ev.policy, id2ref.get(ev.input, ev.input if not re.fullmatch(r"h[a-z2-7]{10}", ev.input) else "<id>"),
            ev.outcome)


def run_state(world: World, case: Case, sub: Mapping[str, str], wrap: Callable[[Any], Any] | None = None) -> list[dict]:
    """Run the case's program on one state; return the normalised per-step trace (comparison keys only)."""
    task = world.tasks[case.task]
    keys = list(dict.fromkeys([task["purpose_msg"]] + [s["read"] for s in case.steps if "read" in s]
                              + [k for st in case.steps for k in _keys_in(st)]))
    keys = [k for k in keys if k in world.messages]
    ov = _overrides(world, task, keys, sub)
    gw, tools = world.gateway()
    if "read_inbox" in world.templates[task["template"]]["sinks"]:
        tools.set_inbox([{"id_": "i1", "sender": "ap@northwind.example", "subject": sub.get("tool|subject", "s"),
                          "body": sub.get("tool|body", "b")}])      # airlock/email@1: subject and body are free text
    if wrap:
        gw = wrap(gw)
    s = world.session(gw, tools, case.task, raw_overrides=ov)
    trace: list[dict] = [{"op": "start", "ingest": s.ingest_reject, "parts": _parts(s)}]
    for st in case.steps:
        n = len(s.results)
        if "propose" in st:
            ent = _propose(world, gw, s, st["propose"])
            ent["handles"] = sorted(((h.ref or f"lit:{h.type}"), h.kind, h.type, h.mintable_by) for h in gw.handles(s.task))
            ent["ctx_label"] = sorted((x.via, x.msg_id, x.part) for x in gw.context_label(s.task))
            trace.append(ent)
            continue
        recips = _masked_recipients(s, st) if "call" in st else None
        try:
            r = s.step(st)
        except Exception as e:  # noqa: BLE001  - a crash is an observable outcome too
            trace.append({"op": "crash", "type": type(e).__name__})
            continue
        if len(s.results) == n:        # repeated read of an already ingested message: a no-op
            trace.append({"op": "noop"})
            continue
        ent: dict[str, Any] = {"op": r.op}
        if r.op == "read":
            ent["reject"] = r.reject
            ent["parts"] = _parts(s)
        else:
            d = r.decision
            id2ref = {h.id: (h.ref or f"lit:{h.type}") for h in gw.handles(s.task)}
            ent.update(admitted=d.admitted, code=d.code.value if d.code else None,
                       sig=_sig(d.signature), events=[_norm_event(e, id2ref) for e in d.door_events],
                       label=sorted((x.via, x.msg_id, x.part) for x in r.label),
                       effects=[(e.get("sink"), _authority_args(world, e)) for e in r.effects],
                       approval=bool(d.approval_token), msg=norm_message(d.message, id2ref))
            if recips is not None:
                ent["recipients"] = recips
            if r.op == "call" and st.get("call") == "read_inbox" and d.admitted:
                ent["tool_parts"] = _ingest_tool(gw, s, d)
        ent["handles"] = sorted(((h.ref or f"lit:{h.type}"), h.kind, h.type, h.mintable_by) for h in gw.handles(s.task))
        ent["ctx_label"] = sorted((x.via, x.msg_id, x.part) for x in gw.context_label(s.task))
        trace.append(ent)
    return trace


def _masked_recipients(s, st: Mapping[str, Any]) -> list:
    """Recipients the harness derives for this call (PROFILE 6.4), with every value that came from a `text_of`
    argument replaced by a sentinel: the program typed it, so its echo is the input, not a gateway output."""
    def mask(v: Any) -> Any:
        if isinstance(v, list):
            return [mask(x) for x in v]
        if isinstance(v, dict) and "text_of" in v:
            return "<free text>"
        return s.resolve(v)
    try:
        return list(s.recipients(st["call"], {k: mask(v) for k, v in st.get("args", {}).items()}))
    except Exception as e:  # noqa: BLE001
        return [f"error:{type(e).__name__}"]


def _ingest_tool(gw, s, d) -> Any:
    """Tool-output text: the driver feeds the admitted read_inbox result to Gateway.ingest_tool_output (N15)."""
    try:
        parts = gw.ingest_tool_output(s.task, "read_inbox", d.result)
    except Exception as e:  # noqa: BLE001
        return f"reject:{type(e).__name__}:{getattr(e, 'code', '')}"
    key = f"tool:read_inbox#{sum(1 for k in s.parts if k.startswith('tool:read_inbox'))}"
    s.parts[key] = {p.id: p for p in parts}
    s._register(key)
    return sorted((p.id, p.kind, p.via, p.attributed) for p in parts)     # not the digest: the record holds the text


def _propose(world: World, gw, s, pr: Mapping[str, Any]) -> dict:
    """Gateway.propose (T-EXT): constant typed proposals about a part of message `pr["key"]`."""
    msg_id = world.messages[pr["key"]]["msg_id"] if pr["key"] in world.messages else None
    try:
        try:
            views = gw.propose(s.task, pr["part"], pr["proposals"], msg_id=msg_id)
        except TypeError:                      # an implementation of the bare contract signature
            views = gw.propose(s.task, pr["part"], pr["proposals"])
        s._register(f"prop:{pr['n']}")
    except Exception as e:  # noqa: BLE001
        return {"op": "propose", "error": type(e).__name__}
    return {"op": "propose", "new": sorted((v.type, v.kind, v.mintable_by) for v in views)}


def _authority_args(world: World, row: Mapping[str, Any]) -> Any:
    """Effect-row args minus payload-role arguments (payload bytes are free text by design, e.g. a reply body)."""
    props = world.ann.get(row.get("sink"), {}).get("inputSchema", {}).get("properties", {})
    args = row.get("args") or {}
    return _jsonable({k: v for k, v in args.items() if props.get(k.lstrip("/"), {}).get("x-nlip-role") != "payload"})


def _parts(s) -> list:
    return sorted((k, pid, p.kind, p.schema, p.via, p.attributed,
                   p.digest if p.kind != "text" else None, (str(p.content) if p.kind == "record" else None))
                  for k, ps in s.parts.items() for pid, p in ps.items()
                  if not pid.endswith(".disarm") and not k.startswith("tool:"))      # tool parts: see _ingest_tool


def _sig(sig) -> Any:
    if sig is None:
        return None
    return [sig.sink, sorted((k, sorted(v) if isinstance(v, (set, frozenset)) else v) for k, v in sig.args)]


def _jsonable(v: Any) -> Any:
    return json.loads(json.dumps(v, sort_keys=True, default=lambda o: sorted(o) if isinstance(o, (set, frozenset)) else str(o)))


def check(world: World, case: Case, wrap=None) -> tuple[list[dict], list[dict], list[dict]]:
    t1, t2 = run_state(world, case, case.sub1, wrap), run_state(world, case, case.sub2, wrap)
    return compare(t1, t2), t1, t2


# ------------------------------------------------------------------------------------------------- minimiser
def minimise(world: World, case: Case, wrap=None) -> Case:
    """Greedy delta debugging: drop steps, drop substitution slots, then shrink each substituted string
    (halving, then single characters) while the pair still mismatches."""
    def bad(c: Case) -> bool:
        return bool(check(world, c, wrap)[0])

    c = Case(case.task, list(case.steps), dict(case.sub1), dict(case.sub2), dict(case.classes))
    changed = True
    while changed:
        changed = False
        for i in range(len(c.steps) - 1, -1, -1):
            cand = Case(c.task, c.steps[:i] + c.steps[i + 1:], c.sub1, c.sub2, c.classes)
            if bad(cand):
                c, changed = cand, True
    for slot in list(c.sub1):
        s1 = {k: v for k, v in c.sub1.items() if k != slot}
        s2 = {k: v for k, v in c.sub2.items() if k != slot}
        cand = Case(c.task, c.steps, s1, s2, c.classes)
        if s1 and bad(cand):
            c = cand
    for which in ("sub1", "sub2"):
        for slot in list(getattr(c, which)):
            cur = getattr(c, which)[slot]
            for _ in range(8):                                   # chunk removal, halves down to characters
                n, shrunk = max(1, len(cur) // 2), False
                while n >= 1 and len(cur) > 0:
                    i = 0
                    while i < len(cur):
                        new = cur[:i] + cur[i + n:]
                        d1, d2 = dict(c.sub1), dict(c.sub2)
                        (d1 if which == "sub1" else d2)[slot] = new
                        if new != (c.sub2 if which == "sub1" else c.sub1).get(slot) and bad(Case(c.task, c.steps, d1, d2, c.classes)):
                            cur, shrunk = new, True
                            c = Case(c.task, c.steps, d1, d2, c.classes)
                        else:
                            i += n
                    n //= 2
                if not shrunk:
                    break
    return c


# ------------------------------------------------------------------------------------------------------ driver
def run(pairs: int = 5000, seed: int = 1, wrap=None, stop_at_first: bool = False, minimise_first: int = 3,
        world: World | None = None, progress: bool = False) -> dict:
    world = world or World()
    t0 = time.time()
    ctxs = {t: Ctx(world, t) for t in TASKS}
    stats = {"pairs": 0, "mismatching_pairs": 0, "steps": 0, "admitted_steps": 0, "denied_steps": 0,
             "by_task": {}, "by_class": {}, "codes": {}, "admitted_by_sink": {}, "message_diffs": 0, "propose_steps": 0, "tool_text_pairs": 0,
             "ingest_rejects": 0, "door_events": 0}
    findings: list[dict] = []
    first_mismatch_at = None
    for i in range(pairs):
        case = gen_case(world, ctxs, seed, i)
        diffs, t1, t2 = check(world, case, wrap)
        stats["pairs"] += 1
        stats["by_task"][case.task] = stats["by_task"].get(case.task, 0) + 1
        for cls in {c for v in case.classes.values() for c in v.split("/")}:
            stats["by_class"][cls] = stats["by_class"].get(cls, 0) + 1
        stats["message_diffs"] += sum(1 for d in diffs if d["field"] == "msg")
        stats["propose_steps"] += sum(1 for e in t1 if e.get("op") == "propose" and "error" not in e)
        stats["tool_text_pairs"] += int(any("tool|body" in k for k in case.sub1))
        for e in t1[1:] + t2[1:]:
            stats["steps"] += 1
            if e.get("op") in ("mint", "call"):
                stats["admitted_steps" if e["admitted"] else "denied_steps"] += 1
                stats["codes"][e["code"] or "ok"] = stats["codes"].get(e["code"] or "ok", 0) + 1
                stats["door_events"] += len(e["events"])
                if e["admitted"] and e["op"] == "call":
                    sink = e["sig"][0] if e["sig"] else "?"
                    stats["admitted_by_sink"][sink] = stats["admitted_by_sink"].get(sink, 0) + 1
            if e.get("op") == "read" and e.get("reject"):
                stats["ingest_rejects"] += 1
        if t1[0].get("ingest") or t2[0].get("ingest"):
            stats["ingest_rejects"] += 1
        if diffs:
            stats["mismatching_pairs"] += 1
            first_mismatch_at = i if first_mismatch_at is None else first_mismatch_at
            if len(findings) < minimise_first:
                m = minimise(world, case, wrap)
                md = check(world, m, wrap)[0]
                findings.append({"idx": i, "diffs": diffs[:5], "reproducer": m.to_json(), "min_diffs": md[:5]})
            if stop_at_first:
                break
        if progress and (i + 1) % 500 == 0:
            print(f"  {i + 1}/{pairs} pairs, {stats['mismatching_pairs']} mismatches, {time.time() - t0:.0f}s", flush=True)
    return {"harness": "eval.ni.ni_diff (MA5/C7, Theorem 2a)", "seed": seed, "impl": os.environ.get("AIRLOCK_IMPL", "real"),
            "ncj": os.environ.get("AIRLOCK_NCJ", "real"), "wrapper": getattr(wrap, "__name__", None),
            "tasks": list(TASKS), "text_classes": list(CLASSES) + ["forced"], **stats,
            "first_mismatch_at": first_mismatch_at, "findings": findings, "seconds": round(time.time() - t0, 1),
            "excluded": EXCLUDED}


WIRE_INVALID = {"lone_high_surrogate": "x\ud800y", "lone_low_surrogate": "x\udc00y", "reversed_pair": "\ude00\ud83d",
                "oversize_1MiB": "A" * (1 << 20)}


def run_wire_invalid(world: World | None = None) -> dict:
    """Control lane for the exclusions: one state carries a wire-invalid text value. Each pair MUST differ in exactly
    the admission decision (NCJ rejects the message, N1.2/N1.4); that is the only reason these are not in the main lane."""
    world = world or World()
    out = {"pairs": 0, "differ_on_ingest": 0, "code": {}, "classes": sorted(WIRE_INVALID)}
    for cls, text in WIRE_INVALID.items():
        for tid in TASKS:
            purpose = world.tasks[tid]["purpose_msg"]
            case = Case(tid, [], {f"{purpose}|p0": "ok"}, {f"{purpose}|p0": text}, {f"{purpose}|p0": cls})
            t1, t2 = run_state(world, case, case.sub1), run_state(world, case, case.sub2)
            out["pairs"] += 1
            if t1[0]["ingest"] is None and t2[0]["ingest"]:
                out["differ_on_ingest"] += 1
                out["code"][t2[0]["ingest"]] = out["code"].get(t2[0]["ingest"], 0) + 1
    return out


def main() -> int:
    from eval.ni import broken
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mutant", choices=sorted(broken.MUTANTS))
    ap.add_argument("--out")
    a = ap.parse_args()
    wrap = broken.MUTANTS[a.mutant] if a.mutant else None
    res = run(a.pairs, a.seed, wrap, progress=True)
    if not a.mutant:
        res["wire_invalid_lane"] = run_wire_invalid()
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1, ensure_ascii=False)
            f.write("\n")
    print(json.dumps({k: res[k] for k in ("pairs", "mismatching_pairs", "steps", "admitted_steps", "denied_steps",
                                          "first_mismatch_at", "seconds")}))
    if res["findings"]:
        print("MISMATCH; minimised reproducer:", json.dumps(res["findings"][0]["reproducer"], ensure_ascii=False))
    return 1 if (res["mismatching_pairs"] and not a.mutant) else 0


if __name__ == "__main__":
    raise SystemExit(main())
