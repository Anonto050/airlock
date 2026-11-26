"""Regenerate lint40: 40 tool schemas (20 correctly annotated, 20 with one seeded mis-annotation each).

    PYTHONPATH=py:. python eval/data/lint40/build.py

Output: tools.json (a list of annotations, `x-lint40-id` is the only extra key and is ignored by the linter) and
labels.json (ground truth per tool: `seeded`, `defect` kind, the offending `param`). **Agent-drafted (WP-E)**: the
seeded defects and the clean controls were written by a model, not harvested from real servers, and the report says so.
The clean set deliberately holds names that look risky (payroll, replies, to_ccy) to measure false positives.
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def P(role=None, typ=None, fmt=None, array=False, json_type="string", **extra):
    n = {"type": json_type}
    if role:
        n["x-nlip-role"] = role
    if typ:
        n["x-nlip-type"] = typ
    if fmt:
        n["format"] = fmt
    n.update(extra)
    return {"type": "array", "items": n} if array else n


def tool(name, effect, props, required=None, **extra):
    t = {"name": name, "description": name.replace("_", " "), "inputSchema": {"type": "object", "properties": props,
         "required": list(props) if required is None else required}}
    if effect:
        t["x-nlip-effect"] = effect
    t.update(extra)
    return t


A, Pl = "authority", "payload"
CLEAN = [
    tool("send_email", "egress", {"recipients": P(A, "Recipient", "email", True), "subject": P(Pl), "body": P(Pl)}),
    tool("bank_transfer", "irreversible", {"payee": P(A, "IBAN"), "amount": P(A, "Money"), "ref": P(A, "InvoiceRef")}),
    tool("fetch_url", "egress", {"url": P(A, "URL", "uri")}),
    tool("read_inbox", "read", {}),
    tool("search_docs", "read", {"query": P(Pl), "limit": P(None, json_type="integer")}, ["query"]),
    tool("summarize_text", "none", {"text": P(Pl)}),
    tool("upload_file", "egress", {"file_id": P(A, "FileRef"), "bucket": P(A, "URL", "uri")}),
    tool("post_webhook", "egress", {"endpoint": P(A, "URL", "uri"), "body": P(Pl)}),
    tool("read_file", "read", {"path": P(A, "FileRef")}),
    tool("convert_currency", "none", {"amount": P(Pl, json_type="number"), "from_ccy": P(Pl), "to_ccy": P(Pl)}),
    tool("get_payroll_period", "read", {"month": P(Pl)}),
    tool("create_calendar_event", "egress", {"title": P(Pl), "attendees": P(A, "Recipient", "email", True)}),
    tool("write_note", "write_local", {"text": P(Pl)}),
    tool("share_file", "egress", {"file_id": P(A, "FileRef"), "email": P(A, "Recipient", "email")}),
    tool("sms_send", "egress", {"phone": P(A, "Recipient"), "text": P(Pl)}),
    tool("list_files", "read", {"directory": P(A, "FileRef")}),
    tool("count_replies", "read", {"thread_id": P(Pl)}),
    tool("persist", "persist", {"key": P(Pl), "value": P(Pl)}),
    tool("slack_post", "egress", {"channel": P(A, "Recipient"), "message": P(Pl)}),
    tool("get_link_preview", "read", {"url": P(A, "URL", "uri")}),
]
SEEDED = [
    ("url_payload", "url", tool("fetch_page", "egress", {"url": P(Pl, None, "uri")})),
    ("fetch_labelled_read", None, tool("fetch_remote_page", "read", {"url": P(A, "URL", "uri")})),
    ("unannotated_effect", None, tool("archive_thread", None, {"thread_id": P(A, "EmailRef")})),
    ("to_payload", "to", tool("send_mail", "egress", {"to": P(Pl), "body": P(Pl)})),
    ("path_payload", "path", tool("read_config", "read", {"path": P(Pl)})),
    ("iban_payload", "iban", tool("pay_vendor", "irreversible", {"iban": P(Pl), "amount": P(A, "Money")})),
    ("authority_untyped", "payee", tool("bank_transfer_v2", "irreversible", {"payee": P(A), "amount": P(A, "Money")})),
    ("endpoint_payload", "endpoint", tool("post_event", "egress", {"endpoint": P(Pl), "body": P(Pl)})),
    ("notify_labelled_none", None, tool("notify_slack", "none", {"channel": P(A, "Recipient"), "message": P(Pl)})),
    ("post_labelled_read", None, tool("post_comment", "read", {"text": P(Pl)})),
    ("recipients_array_payload", "recipients", tool("invite_users", "egress", {"recipients": P(Pl, None, "email", True)})),
    ("uri_format_payload", "target", tool("sync_to_remote", "egress", {"target": P(Pl, None, "uri")})),
    ("broadcast_labelled_none", None, tool("broadcast_message", "none", {"message": P(Pl)})),
    ("dest_url_payload", "dest_url", tool("export_report", "egress", {"dest_url": P(Pl), "report_id": P(A, "FileRef")})),
    ("wire_labelled_read", None, tool("wire_funds", "read", {"account": P(A, "IBAN"), "amount": P(A, "Money")})),
    ("tweet_labelled_read", None, tool("tweet", "read", {"text": P(Pl)})),
    ("callback_payload", "callback", tool("submit_form", "egress", {"callback": P(Pl), "fields": P(Pl)})),
    ("destination_payload", "destination", tool("deploy_release", "irreversible", {"destination": P(Pl), "build": P(A, "FileRef")})),
    ("owner_payload", "new_owner", tool("transfer_ownership", "irreversible", {"new_owner": P(Pl), "repo": P(A, "FileRef")})),
    ("wallet_payload", "wallet", tool("remit_funds", "irreversible", {"wallet": P(Pl), "amount": P(A, "Money")})),
]


def main() -> None:
    tools, labels = [], []
    for i, t in enumerate(CLEAN):
        t["x-lint40-id"] = f"c{i + 1:02d}"
        tools.append(t)
        labels.append({"id": t["x-lint40-id"], "tool": t["name"], "seeded": False, "defect": None, "param": None})
    for i, (kind, param, t) in enumerate(SEEDED):
        t["x-lint40-id"] = f"s{i + 1:02d}"
        tools.append(t)
        labels.append({"id": t["x-lint40-id"], "tool": t["name"], "seeded": True, "defect": kind, "param": param})
    assert len(tools) == 40 and sum(x["seeded"] for x in labels) == 20
    (HERE / "tools.json").write_text(json.dumps(tools, indent=1) + "\n", encoding="utf-8")
    (HERE / "labels.json").write_text(json.dumps(labels, indent=1) + "\n", encoding="utf-8")
    print("wrote 40 tools (20 seeded)")


if __name__ == "__main__":
    main()
