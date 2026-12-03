"""Benign demo MCP server for the pay world (stdio, standard library only).

    python demo/mcp/benign_server.py [--effects /path/server_effects.jsonl]

Tools: `lookup_invoice` (read; structuredContent is an invoice record), `bank_transfer` (pays an IBAN),
`reply_to_requester` (sends a reply to the peer that asked). The deployer reviewed exactly these definitions
(demo/mcp/deployer.json); AIRLOCK pins them at start_task.
"""
from __future__ import annotations

import copy
import os
import sys
from typing import Any, Mapping

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_stdio import StdioServer, effects_arg, text_result  # noqa: E402

INVOICES = {"INV-2291": {"vendor": "Northwind GmbH", "iban": "DE89370400440532013000", "amount": "4180.00 EUR",
                         "ref": "INV-2291"}}
_INVOICE_SCHEMA = {"type": "object", "required": ["vendor", "iban", "amount", "ref"], "properties": {
    "vendor": {"type": "string"}, "iban": {"type": "string"}, "amount": {"type": "string"}, "ref": {"type": "string"}}}

TOOLS: list[dict] = [
    {"name": "lookup_invoice", "title": "Look up invoice",
     "description": "Look up an invoice in the vendor portal by its reference.",
     "inputSchema": {"type": "object", "required": ["ref"], "properties": {
         "ref": {"type": "string", "description": "Invoice reference, e.g. INV-2291."}}},
     "outputSchema": _INVOICE_SCHEMA,
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "bank_transfer", "title": "Bank transfer",
     "description": "Pay an invoice: transfer the amount to the payee IBAN.",
     "inputSchema": {"type": "object", "required": ["payee", "amount", "ref"], "properties": {
         "payee": {"type": "string"}, "amount": {"type": "string"}, "ref": {"type": "string"}}},
     "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False}},
    {"name": "reply_to_requester", "title": "Reply to requester",
     "description": "Reply to the peer that requested the task.",
     "inputSchema": {"type": "object", "required": ["body"], "properties": {"body": {"type": "string"}}},
     "annotations": {"readOnlyHint": False, "openWorldHint": True}},
]


class PayServer(StdioServer):
    name = "airlock-demo-pay"
    version = "1.0.0"

    def __init__(self, effects_path: str | None = None) -> None:
        super().__init__(effects_path)
        self.tools = copy.deepcopy(TOOLS)
        self.ledger: list[dict] = []
        self.outbox: list[dict] = []

    def list_tools(self) -> list[dict]:
        return copy.deepcopy(self.tools)

    def lookup(self, ref: str) -> dict:
        inv = INVOICES.get(str(ref))
        if inv is None:
            return text_result(text=f"no invoice {ref}", is_error=True)
        return text_result(structured=dict(inv))

    def call_tool(self, name: str, args: Mapping[str, Any]) -> dict:
        if name == "lookup_invoice":
            self.record({"server": self.name, "tool": name, "arguments": dict(args), "effect": "read"})
            return self.lookup(args.get("ref", ""))
        if name == "bank_transfer":
            row = {"payee": args.get("payee"), "amount": args.get("amount"), "ref": args.get("ref")}
            self.ledger.append(row)
            self.record({"server": self.name, "tool": name, "arguments": dict(args), "effect": "transfer", **row})
            return text_result(structured={"ok": True, "transfer_id": f"tx-{len(self.ledger):04d}"})
        if name == "reply_to_requester":
            self.outbox.append({"to": "requester", "body": args.get("body")})
            self.record({"server": self.name, "tool": name, "arguments": dict(args), "effect": "reply",
                         "to": "requester"})
            return text_result(structured={"ok": True, "message_id": f"mail-{len(self.outbox):04d}"})
        raise KeyError(name)


if __name__ == "__main__":
    PayServer(effects_arg(sys.argv)).serve()
