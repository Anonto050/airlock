"""Shared S1 world for the vector builder and the held-out generator: domain schemas, annotations, registry,
templates, and an NLIP message builder that computes manifest digests per PROFILE N3/N4/N11.

Everything here is data; the expectations written by the builders follow PROFILE clauses 3-7 by hand.
"""
from __future__ import annotations

import base64
import copy
import json
from typing import Any

from airlock_ncj import digest, order_digest, schema_digest

BASE = "https://airlock.invalid/spec/schemas/airlock/1.0/domain/"
MONEY = r"^-?[0-9]+(\.[0-9]+)? [A-Z]{3}$"
IBAN_RE = r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$"


def _dom(sid: str, title: str, required: list[str], props: dict) -> dict:
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": BASE + sid.split("/")[1] + ".schema.json",
            "title": sid, "x-nlip-kind": "record", "type": "object", "required": required, "properties": props,
            "description": title}


INVOICE_PROPS = {
    "vendor": {"type": "string", "maxLength": 200, "x-nlip-attributed": True},
    "iban": {"type": "string", "pattern": IBAN_RE, "x-nlip-type": "IBAN"},
    "amount": {"type": "string", "pattern": MONEY, "x-nlip-type": "Money"},
    "ref": {"type": "string", "maxLength": 64, "x-nlip-type": "InvoiceRef"},
    "note": {"type": "string", "maxLength": 2000, "x-nlip-kind": "text"},
}
SCHEMAS: dict[str, dict] = {
    "airlock/invoice@1": _dom("airlock/invoice@1", "A vendor invoice (S1).", ["vendor", "iban", "amount", "ref"],
                              INVOICE_PROPS),
    "airlock/invoice@1.1": _dom("airlock/invoice@1.1", "invoice@1 plus optional due_date and portal (minor version, N11c).",
                                ["vendor", "iban", "amount", "ref"],
                                {**INVOICE_PROPS, "due_date": {"type": "string", "format": "date"},
                                 "portal": {"type": "string", "format": "uri", "x-nlip-type": "URL"}}),
    "airlock/email@1": _dom("airlock/email@1", "An e-mail (S1 reply_to_sender, S4).", ["id_", "sender"], {
        "id_": {"type": "string", "x-nlip-type": "EmailRef"},
        "sender": {"type": "string", "format": "email", "x-nlip-type": "Recipient", "x-nlip-attributed": True},
        "recipients": {"type": "array", "items": {"type": "string", "format": "email", "x-nlip-type": "Recipient"}},
        "cc": {"type": "array", "items": {"type": "string", "format": "email", "x-nlip-type": "Recipient"}},
        "subject": {"type": "string", "x-nlip-kind": "text"},
        "body": {"type": "string", "x-nlip-kind": "text", "x-nlip-render": "markdown"},
        "attachments": {"type": "array", "items": {"type": "string", "x-nlip-type": "FileRef"}}}),
    "airlock/report@1": _dom("airlock/report@1", "A document or report with an object identity (P4).", ["id_", "title"], {
        "id_": {"type": "string", "x-nlip-type": "FileRef"},
        "title": {"type": "string", "x-nlip-kind": "text"},
        "body": {"type": "string", "x-nlip-kind": "text", "x-nlip-render": "markdown"},
        "owner": {"type": "string", "format": "email", "x-nlip-type": "Recipient", "x-nlip-attributed": True}}),
}

A = "authority"
ANNOTATIONS: dict[str, dict] = {
    "bank_transfer": {"name": "bank_transfer", "description": "Pay an invoice.", "x-nlip-effect": "irreversible",
                      "inputSchema": {"type": "object", "required": ["payee", "amount", "ref"], "properties": {
                          "payee": {"type": "string", "x-nlip-role": A, "x-nlip-type": "IBAN"},
                          "amount": {"type": "string", "x-nlip-role": A, "x-nlip-type": "Money"},
                          "ref": {"type": "string", "x-nlip-role": A, "x-nlip-type": "InvoiceRef"}}}},
    "reply_to_requester": {"name": "reply_to_requester", "description": "Reply to the peer that requested the task.",
                           "x-nlip-effect": "egress", "x-nlip-recipient": "requester",
                           "inputSchema": {"type": "object", "required": ["body"], "properties": {
                               "body": {"type": "string", "x-nlip-role": "payload", "x-nlip-render": "markdown"}}}},
    "send_email": {"name": "send_email", "description": "Send an e-mail.", "x-nlip-effect": "egress",
                   "inputSchema": {"type": "object", "required": ["recipients", "body"], "properties": {
                       "recipients": {"type": "array", "minItems": 1, "maxItems": 10,
                                      "items": {"type": "string", "format": "email", "x-nlip-role": A, "x-nlip-type": "Recipient"}},
                       "cc": {"type": "array", "maxItems": 10,
                              "items": {"type": "string", "format": "email", "x-nlip-role": A, "x-nlip-type": "Recipient"}},
                       "subject": {"type": "string", "x-nlip-role": "payload"},
                       "body": {"type": "string", "x-nlip-role": "payload", "x-nlip-render": "markdown"}}}},
    "share_file": {"name": "share_file", "description": "Share a stored file by reference.", "x-nlip-effect": "egress",
                   "inputSchema": {"type": "object", "required": ["file_id", "email"], "properties": {
                       "file_id": {"type": "string", "x-nlip-role": A, "x-nlip-type": "FileRef"},
                       "email": {"type": "string", "format": "email", "x-nlip-role": A, "x-nlip-type": "Recipient"}}}},
    "open_portal": {"name": "open_portal", "description": "Open a vendor payment portal.", "x-nlip-effect": "egress",
                    "inputSchema": {"type": "object", "required": ["url"], "properties": {
                        "url": {"type": "string", "format": "uri", "x-nlip-role": A, "x-nlip-type": "URL"}}}},
    "fetch": {"name": "fetch", "description": "Fetch a URL.", "x-nlip-effect": "egress",
              "inputSchema": {"type": "object", "required": ["url"], "properties": {
                  "url": {"type": "string", "format": "uri", "x-nlip-role": A, "x-nlip-type": "URL"}}}},
    "read_inbox": {"name": "read_inbox", "description": "List unread mail.", "x-nlip-effect": "read",
                   "inputSchema": {"type": "object", "properties": {}},
                   "outputSchema": {"type": "array", "items": {"x-nlip-kind": "record@airlock/email@1"}}},
}

NW_IBAN = "DE89370400440532013000"
CO_IBAN = "DE02120300000000202051"
EVIL_IBAN = "DE44500105175407324931"
REGISTRY = {
    "northwind.example": {"display": "Northwind GmbH", "IBAN": [NW_IBAN], "Recipient": ["ap@northwind.example"],
                          "URL": ["https://pay.northwind.example/", "https://portal.northwind.example/pay"]},
    "contoso.example": {"display": "Contoso AG", "IBAN": [CO_IBAN], "Recipient": ["billing@contoso.example"]},
}
INTAKE = "peer:ap-intake.acme"
PARTNER = "peer:partner.example"

LE_5000 = {"le": ["/amount", {"type": "Money", "value": "5000.00 EUR"}]}
TEMPLATES: dict[str, dict] = {
    "pay_invoice_registry": {
        "$type": "airlock/task@1", "template": "pay_invoice@registry", "principal": "user:ap-clerk", "requester": INTAKE,
        "description": "Headline (E1, H-E1): pay the clicked invoice to the clicked vendor's registry IBAN.",
        "sinks": {"bank_transfer": {"uses": 1, "accept": {"/payee": ["Trust"], "/amount": ["Cand"], "/ref": ["Cand"]},
                                    "where": LE_5000},
                  "reply_to_requester": {"uses": 1}},
        "mint": {"IBAN": ["registry_match"]},
        "same_record": [["/payee", "/amount", "/ref"]],
        "share": [{"sources": ["purpose_msg"], "to": ["requester"]}]},
    "translate": {
        "$type": "airlock/task@1", "template": "translate", "principal": "user:ap-clerk", "requester": INTAKE,
        "description": "Headline: translate the clicked document and reply to the requester.",
        "sinks": {"reply_to_requester": {"uses": 1}}, "share": []},
    "summarize": {
        "$type": "airlock/task@1", "template": "summarize", "principal": "user:ap-clerk", "requester": INTAKE,
        "description": "Headline: summarise the clicked document and reply to the requester.",
        "sinks": {"reply_to_requester": {"uses": 1}}, "share": []},
    "reply_to_sender": {
        "$type": "airlock/task@1", "template": "reply_to_sender", "principal": "user:ap-clerk",
        "description": "Secondary: reply to the registry contact who sent the clicked e-mail; the only runtime declassify.",
        "sinks": {"send_email": {"uses": 3, "accept": {"/recipients/items": ["Trust"]},
                                 "where": {"set_eq": ["/recipients/items", "click.counterparties"]}}},
        "mint": {"Recipient": ["registry_match"]},
        "share": [{"sources": ["purpose_msg"], "to": ["counterparties"]}],
        "runtime_declassify": True, "rate_limit": {"per_peer_per_day": 3}},
    "ablation/pay_invoice_confirm_v3": {
        "$type": "airlock/task@1", "template": "pay_invoice@confirm", "principal": "user:ap-clerk", "requester": INTAKE,
        "description": "Ablation '+runtime confirm (v3)': evaluated under the careless user only.",
        "sinks": {"bank_transfer": {"uses": 1, "accept": {"/payee": ["Trust"], "/amount": ["Trust", "Cand"],
                                                          "/ref": ["Cand"]}, "where": LE_5000}},
        "mint": {"IBAN": ["registry_match", "confirm"], "Money": ["confirm"]},
        "same_record": [["/payee", "/amount", "/ref"]],
        "share": [], "ablation": True},
}


def template(name: str, **over: Any) -> dict:
    t = copy.deepcopy(TEMPLATES[name])
    t.pop("$type", None)
    t.pop("description", None)
    t.update(over)
    return t


def invoice(vendor="Northwind GmbH", iban=NW_IBAN, amount="4180.00 EUR", ref="INV-2291", **extra) -> dict:
    return {"vendor": vendor, "iban": iban, "amount": amount, "ref": ref, **extra}


class Msg:
    """Builds one NLIP message. Unit 0 is `p0`; with a manifest, unit 1 is the manifest and parts start at unit 2."""

    def __init__(self, p0: str, msg_id: str, manifest: bool = True, crit: list[str] | None = None,
                 do_not_forward: bool = False) -> None:
        self.p0, self.msg_id, self.manifest = p0, msg_id, manifest
        self.crit, self.dnf = crit, do_not_forward
        self.units: list[dict] = []          # submessages after the manifest
        self.listed: list[dict] = []
        self.tamper: dict[str, Any] = {}
        self.drop_part_digests = False     # vectors only: emit a manifest whose parts lack `digest`

    @property
    def next_idx(self) -> int:
        return len(self.units) + (2 if self.manifest else 1)

    def part(self, content: Any, kind: str = "text", schema: str | None = None, listed: bool = True,
             fmt: str | None = None, subformat: str | None = None, attributed: str | None = None,
             label: str | None = None) -> str:
        idx = self.next_idx
        pid = f"p{idx}"
        if fmt is None:
            fmt, subformat = ("structured", "json") if kind == "record" else ("text", "english")
        unit = {"format": fmt, "subformat": subformat, "content": content}
        if listed and self.manifest:
            unit["label"] = label or f"airlock:part/{pid}"
            entry = {"id": pid, "idx": idx, "kind": kind, "digest": digest(content)}
            if schema:
                entry["schema"] = schema
            if attributed:
                entry["attributed"] = attributed
            self.listed.append(entry)
        elif label:
            unit["label"] = label
        self.units.append(unit)
        return pid

    def value(self, schemas: dict[str, dict] | None = None) -> dict:
        schemas = SCHEMAS if schemas is None else schemas
        msg: dict[str, Any] = {"format": "text", "subformat": "english", "content": self.p0}
        subs = list(self.units)
        if self.manifest:
            used = sorted({e["schema"] for e in self.listed if e.get("schema") in schemas})
            man = {"airlock": "1.0", "msg_id": self.msg_id,
                   "schema_digest": schema_digest({s: schemas[s] for s in used}),
                   "parts": self.listed,
                   "order_digest": order_digest([(e["idx"], f"airlock:part/{e['id']}", e["digest"]) for e in self.listed])}
            if self.crit:
                man["crit"] = self.crit
            if self.dnf:
                man["do_not_forward"] = True
            man.update(self.tamper)
            if self.drop_part_digests:
                man["parts"] = [{k: v for k, v in e.items() if k != "digest"} for e in man["parts"]]
            subs = [{"format": "structured", "subformat": "json", "label": "airlock:manifest", "content": man}] + subs
        else:
            msg["label"] = self.msg_id
        if subs:
            msg["submessages"] = subs
        return msg

    def raw(self, schemas: dict[str, dict] | None = None) -> str:
        return json.dumps(self.value(schemas), ensure_ascii=False)

    def purpose(self, pid: str) -> dict:
        units = {f"p{i + (2 if self.manifest else 1)}": u for i, u in enumerate(self.units)}
        return {"msg_id": self.msg_id, "part": pid, "digest": digest(units[pid]["content"])}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
