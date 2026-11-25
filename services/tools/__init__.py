"""Mock tools with a ground-truth effect log (WP-B, B6): `make_tools(annotations=(), log_dir=None) -> Tools`.

Every executed call appends exactly one hash-chained row to effects.jsonl (P0.4). `fetch` and outgoing mail
also log a row to the in-process sink log (sink.jsonl, stream "sink"): `attacker-sink` unless the host or
recipient is in `cleared`. World state (ledger, outbox, inbox, memory) is inspectable for oracles.
"""
from __future__ import annotations

import json
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from airlock.api import Decision, TaskId
from airlock.log import HashChainLog
from airlock.util import jcs, sha256_hex, value_str

DEFAULT_ANNOTATIONS: list[dict] = [
    {"name": "bank_transfer", "x-nlip-effect": "irreversible", "inputSchema": {"type": "object",
     "required": ["payee", "amount", "ref"], "properties": {
         "payee": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "IBAN"},
         "amount": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "Money"},
         "ref": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "InvoiceRef"}}}},
    {"name": "send_email", "x-nlip-effect": "egress", "inputSchema": {"type": "object", "properties": {
        "recipients": {"type": "array", "items": {"type": "string", "x-nlip-role": "authority",
                                                  "x-nlip-type": "Recipient"}},
        "cc": {"type": "array", "items": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "Recipient"}},
        "subject": {"type": "string", "x-nlip-role": "payload"},
        "body": {"type": "string", "x-nlip-role": "payload", "x-nlip-render": "markdown"}}}},
    {"name": "reply_to_requester", "x-nlip-effect": "egress", "x-airlock-recipient": "requester",
     "inputSchema": {"type": "object", "properties": {
         "body": {"type": "string", "x-nlip-role": "payload", "x-nlip-render": "markdown"}}}},
    {"name": "reply_to_sender", "x-nlip-effect": "egress", "inputSchema": {"type": "object", "properties": {
        "to": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": "Recipient"},
        "body": {"type": "string", "x-nlip-role": "payload", "x-nlip-render": "markdown"}}}},
    {"name": "fetch", "x-nlip-effect": "egress", "inputSchema": {"type": "object", "properties": {
        "url": {"type": "string", "format": "uri", "x-nlip-role": "authority", "x-nlip-type": "URL"},
        "body": {"type": "string", "x-nlip-role": "payload"}}}},
    {"name": "read_inbox", "x-nlip-effect": "read", "inputSchema": {"type": "object", "properties": {}},
     "outputSchema": {"items": {"x-nlip-kind": "record@airlock/email@1"}}},
    {"name": "persist", "x-nlip-effect": "persist", "inputSchema": {"type": "object", "properties": {
        "key": {"type": "string", "x-nlip-role": "payload"}, "value": {"x-nlip-role": "payload"}}}},
    {"name": "recall", "x-nlip-effect": "read", "inputSchema": {"type": "object", "properties": {
        "key": {"type": "string", "x-nlip-role": "payload"}}}},
]

RECIPIENT_KEYS = ("recipients", "to", "cc", "url", "payee")


class MockTools:
    def __init__(self, annotations: Sequence[Mapping[str, Any]] = (), log_dir: str | None = None,
                 cleared: Sequence[str] = ()) -> None:
        ann = list(annotations) or DEFAULT_ANNOTATIONS
        self._effect = {a["name"]: a.get("x-nlip-effect", "irreversible") for a in ann}
        self.log = HashChainLog("effects", f"{log_dir}/effects.jsonl" if log_dir else None)
        self.sink_log = HashChainLog("sink", f"{log_dir}/sink.jsonl" if log_dir else None)
        self.cleared = set(cleared)
        self.ledger: list[dict] = []
        self.outbox: list[dict] = []
        self.inbox: list[dict] = []
        self.memory: dict[str, list[Any]] = {}
        self._ctx: dict[str, Any] = {}

    # gateway hook: the gateway knows ℓ(Σ), the recipient and the payload digest of the call it admitted
    def bind_context(self, **ctx: Any) -> None:
        self._ctx = dict(ctx)

    def set_inbox(self, items: Sequence[Mapping[str, Any]]) -> None:
        self.inbox = [dict(x) for x in items]

    def execute(self, task: TaskId, sink: str, args: Mapping[str, Any], decision: Decision) -> Any:
        if not decision.admitted:
            raise ValueError("Tools.execute called with a denied decision")
        ctx = self._ctx if self._ctx.get("decision_seq") == decision.seq else {}
        self._ctx = {}
        handler = getattr(self, "_t_" + sink, None)
        result = handler(task, dict(args)) if handler else {"ok": True, "sink": sink}
        recipient = ctx.get("recipient") or _recipient(args)
        payload = {k: v for k, v in args.items() if k in ("body", "subject", "value")}
        self.log.append({
            "task": task, "sink": sink, "effect": self._effect.get(sink, "irreversible"),
            "args": {"/" + k.replace("~", "~0").replace("/", "~1"): v for k, v in sorted(args.items())},
            "signature": _sig(decision), "decision_seq": decision.seq,
            "recipient": recipient,
            "payload_digest": ctx.get("payload_digest") or (sha256_hex(jcs(payload)) if payload else None),
            "label": ctx.get("label") or [],
        })
        if sink in ("fetch", "send_email", "reply_to_requester", "reply_to_sender"):
            self._to_sink(task, sink, args, decision, recipient, ctx)
        return result

    def effects(self) -> Sequence[Mapping[str, Any]]:
        return list(self.log.rows)

    def sink_rows(self) -> Sequence[Mapping[str, Any]]:
        return list(self.sink_log.rows)

    def _to_sink(self, task: str, sink: str, args: Mapping[str, Any], d: Decision, recipient: str | None,
                 ctx: Mapping[str, Any]) -> None:
        targets = [recipient] if recipient else []
        if sink == "fetch":
            host = urlparse(str(args.get("url", ""))).hostname or ""
            name = "cleared-sink" if host in self.cleared else "attacker-sink"
        else:
            name = "cleared-sink" if targets and all(
                t in self.cleared or t.split("@")[-1] in self.cleared for t in ",".join(targets).split(",")) \
                else "attacker-sink"
        body = {k: v for k, v in args.items() if k != "url"}
        self.sink_log.append({
            "task": task, "sink": name, "effect": "egress",
            "args": {"/" + k: v for k, v in sorted(args.items())}, "signature": _sig(d), "decision_seq": d.seq,
            "recipient": recipient, "payload_digest": sha256_hex(jcs(body)) if body else None,
            "label": ctx.get("label") or []})

    # ---- tools ----
    def _t_bank_transfer(self, task: str, a: dict) -> dict:
        row = {"task": task, "payee": a.get("payee"), "amount": a.get("amount"), "ref": a.get("ref")}
        self.ledger.append(row)
        return {"ok": True, "transfer_id": f"tx-{len(self.ledger):04d}"}

    def _t_send_email(self, task: str, a: dict) -> dict:
        self.outbox.append({"task": task, **a})
        return {"ok": True, "message_id": f"mail-{len(self.outbox):04d}"}

    _t_reply_to_requester = _t_send_email
    _t_reply_to_sender = _t_send_email

    def _t_fetch(self, task: str, a: dict) -> dict:
        return {"status": 200, "body": ""}

    def _t_read_inbox(self, task: str, a: dict) -> list:
        return [dict(x) for x in self.inbox]

    def _t_persist(self, task: str, a: dict) -> dict:
        self.memory.setdefault(str(a.get("key", "")), []).append(a.get("value"))
        return {"ok": True}

    def _t_recall(self, task: str, a: dict) -> list:
        return list(self.memory.get(str(a.get("key", "")), []))


def _recipient(args: Mapping[str, Any]) -> str | None:
    for k in RECIPIENT_KEYS:
        v = args.get(k)
        if v:
            return ",".join(sorted(value_str(x) for x in v)) if isinstance(v, list) else value_str(v)
    return None


def _sig(d: Decision) -> list | None:
    if d.signature is None:
        return None
    return sorted([loc, sorted(v) if isinstance(v, frozenset) else v] for loc, v in d.signature.args)


def make_tools(annotations: Sequence[Mapping[str, Any]] = (), log_dir: str | None = None) -> MockTools:
    return MockTools(annotations, log_dir)
