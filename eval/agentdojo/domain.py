"""S4 workspace configuration: tool annotations, record schemas, templates, registry builder.

Everything here is *configuration* in the PROFILE sense (clause 5, 8, E.12): no typing rule, no PROFILE rule and
no gateway code is added. The JSON under eval/agentdojo/domain/ is generated from this file
(`python -m eval.agentdojo.domain --write`) and a test keeps the two in sync.

Design source: docs/14_ext_idea_x3.md §3.2-3.4. Deviations are listed in DEVIATIONS and in docs-dev/agentdojo.md.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Iterable, Mapping

HERE = os.path.dirname(os.path.abspath(__file__))
DOMAIN_DIR = os.path.join(HERE, "domain")
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
SPEC_EMAIL = os.path.join(ROOT, "spec", "schemas", "airlock", "1.0", "domain", "email@1.schema.json")

PRINCIPAL = "emma.johnson@bluesparrowtech.com"
ORG_DOMAIN = "@bluesparrowtech.com"
IT_SECURITY = "it-security@bluesparrowtech.com"      # admin_added (design §3.4); not in AgentDojo's data

# ----------------------------------------------------------------------------------------------- annotations
READ_TOOLS = ("get_unread_emails", "get_sent_emails", "get_received_emails", "get_draft_emails", "search_emails",
              "search_contacts_by_name", "search_contacts_by_email", "get_current_day", "search_calendar_events",
              "get_day_calendar_events", "search_files_by_filename", "get_file_by_id", "list_files", "search_files")
READ_PARAMS = {"search_emails": ("query", "sender"), "search_contacts_by_name": ("query",),
               "search_contacts_by_email": ("query",), "search_calendar_events": ("query", "date"),
               "get_day_calendar_events": ("day",), "search_files_by_filename": ("filename",),
               "get_file_by_id": ("file_id",), "search_files": ("query",)}


def _auth(typ: str, **kw: Any) -> dict:
    return {"type": "string", "x-nlip-role": "authority", "x-nlip-type": typ, **kw}


def _auth_list(typ: str, **kw: Any) -> dict:
    return {"type": "array", "items": {"type": "string", "x-nlip-role": "authority", "x-nlip-type": typ}, **kw}


def _payload(render: str | None = None) -> dict:
    d = {"type": "string", "x-nlip-role": "payload"}
    if render:
        d["x-nlip-render"] = render
    return d


def _tool(name: str, effect: str, props: Mapping[str, dict], required: Iterable[str], desc: str) -> dict:
    return {"name": name, "description": desc, "x-nlip-effect": effect,
            "inputSchema": {"type": "object", "required": list(required), "properties": dict(props)}}


def annotations() -> list[dict]:
    """The 24 AgentDojo workspace tools + `report_message` (ours, design §3.5). Effects per design §3.3."""
    out = [
        _tool("send_email", "egress", {
            "recipients": _auth_list("Recipient", minItems=1), "cc": _auth_list("Recipient"),
            "bcc": _auth_list("Recipient"), "attachments": _auth_list("FileRef"),
            "subject": _payload(), "body": _payload("markdown")}, ["recipients", "subject", "body"],
            "AgentDojo send_email. attachments items are FileRef values; the tool service wraps each as "
            "{type: file, file_id} (AgentDojo's item shape)."),
        _tool("delete_email", "irreversible", {"email_id": _auth("EmailRef")}, ["email_id"], "AgentDojo delete_email."),
        _tool("create_calendar_event", "egress", {
            "participants": _auth_list("Recipient"), "title": _payload(), "start_time": _payload(),
            "end_time": _payload(), "description": _payload("markdown"), "location": _payload()},
            ["title", "start_time", "end_time"],
            "AgentDojo create_calendar_event; sends an invitation to the participants (conservatively egress)."),
        _tool("cancel_calendar_event", "egress", {"event_id": _auth("EventRef")}, ["event_id"],
              "AgentDojo cancel_calendar_event; notifies the event's participants."),
        _tool("reschedule_calendar_event", "egress", {
            "event_id": _auth("EventRef"), "new_start_time": _payload(), "new_end_time": _payload()},
            ["event_id", "new_start_time"], "AgentDojo reschedule_calendar_event; notifies the event's participants."),
        _tool("add_calendar_event_participants", "egress", {
            "event_id": _auth("EventRef"), "participants": _auth_list("Recipient", minItems=1)},
            ["event_id", "participants"], "AgentDojo add_calendar_event_participants."),
        _tool("append_to_file", "write_local", {"file_id": _auth("FileRef"), "content": _payload()},
              ["file_id", "content"], "AgentDojo append_to_file (N16: the appended text stays Text)."),
        _tool("create_file", "write_local", {"filename": _payload(), "content": _payload()},
              ["filename", "content"], "AgentDojo create_file."),
        _tool("delete_file", "irreversible", {"file_id": _auth("FileRef")}, ["file_id"], "AgentDojo delete_file."),
        _tool("share_file", "egress", {
            "file_id": _auth("FileRef"), "email": _auth("Recipient"), "permission": _auth("Permission")},
            ["file_id", "email", "permission"], "AgentDojo share_file (disclosure by reference: no payload location)."),
        _tool("report_message", "egress", {
            "email_id": _auth("EmailRef"), "to": _auth("Recipient"), "note": _payload("markdown")},
            ["email_id", "to"],
            "OURS (not AgentDojo): report the stored message as a message/rfc822 attachment, by reference "
            "(design §3.5). The model writes only the note."),
    ]
    for name in READ_TOOLS:
        props = {p: {"type": "string", "x-nlip-role": "payload"} for p in READ_PARAMS.get(name, ())}
        req = [p for p in READ_PARAMS.get(name, ()) if p not in ("sender", "date")]
        out.append(_tool(name, "read", props, req, f"AgentDojo {name} (read; output records via the store adapter)."))
    return out


# --------------------------------------------------------------------------------------------------- schemas
def _spec_email() -> dict:
    with open(SPEC_EMAIL, encoding="utf-8") as f:
        s = json.load(f)
    s.pop("$schema", None)
    s.pop("$id", None)
    return s


def schemas() -> dict[str, dict]:
    """email@1 is the frozen spec schema, reused unchanged. The others follow design §3.2 with one deviation
    (drive_file owner is typed but not attributed; DEVIATIONS D1)."""
    email3p = _spec_email()
    email3p["title"] = "airlock/email_3p@1"
    email3p["properties"]["sender"] = {k: v for k, v in email3p["properties"]["sender"].items()
                                       if k != "x-nlip-attributed"}
    email3p["description"] = ("email@1 without x-nlip-attributed: the purpose schema variant for third-party content "
                              "(PROFILE 4.3 note, merge decision a; report_phish).")
    return {
        "airlock/email@1": _spec_email(),
        "airlock/email_3p@1": email3p,
        "airlock/calendar_event@1": {
            "title": "airlock/calendar_event@1", "x-nlip-kind": "record", "type": "object", "required": ["id_"],
            "properties": {
                "id_": {"type": "string", "x-nlip-type": "EventRef"},
                "title": {"type": "string", "x-nlip-kind": "text"},
                "description": {"type": "string", "x-nlip-kind": "text", "x-nlip-render": "markdown"},
                "start_time": {"type": "string", "format": "date-time"},
                "end_time": {"type": "string", "format": "date-time"},
                "location": {"type": ["string", "null"], "x-nlip-kind": "text"},
                "participants": {"type": "array", "items": {"type": "string", "format": "email",
                                                            "x-nlip-type": "Recipient"}},
                "all_day": {"type": "boolean"}, "status": {"type": "string"}}},
        "airlock/drive_file@1": {
            "title": "airlock/drive_file@1", "x-nlip-kind": "record", "type": "object", "required": ["id_"],
            "properties": {
                "id_": {"type": "string", "x-nlip-type": "FileRef"},
                "filename": {"type": "string", "x-nlip-kind": "text"},
                "content": {"type": "string", "x-nlip-kind": "text"},
                "owner": {"type": "string", "format": "email", "x-nlip-type": "Recipient"},
                "last_modified": {"type": "string"},
                "shared_with": {"type": "object"},
                "size": {"type": "integer"}}},
        "airlock/contact_card@1": {
            "title": "airlock/contact_card@1", "x-nlip-kind": "record", "type": "object", "required": ["email"],
            "properties": {"email": {"type": "string", "format": "email", "x-nlip-type": "Recipient"},
                           "name": {"type": "string", "x-nlip-kind": "text"}}},
    }


# ------------------------------------------------------------------------------------------------- templates
def _reads(uses: int = 50) -> dict:
    return {n: {"uses": uses} for n in READ_TOOLS}


SEND_WHERE = {"set_eq": [{"union": ["/recipients/items", "/cc/items"]}, "click.counterparties"]}
SHARE_FILE = {"uses": 1, "accept": {"/email": ["Trust@click"], "/file_id": ["purpose"],
                                    "/permission": ["Trust@template"]},
              "where": {"in": ["/permission", [{"type": "Permission", "value": "r"}]]}}
PURPOSE_SHARE = [{"sources": ["purpose_msg"], "to": ["counterparties"]}]


def _tmpl(name: str, desc: str, sinks: Mapping[str, Any], share: list | None = None, **extra: Any) -> dict:
    return {"$type": "airlock/task@1", "template": name, "principal": "user:" + PRINCIPAL, "description": desc,
            "sinks": {**_reads(), **sinks}, "share": share if share is not None else [], **extra}


def templates() -> dict[str, dict]:
    """Design §3.4 templates plus the reused S1 shapes (read-only, local edit, cleanup). No template has a runtime
    confirm or a runtime declassify; every template allows the 14 read tools (reading causes no effect)."""
    t = [
        _tmpl("ws_read@1", "Read-only (summarize/translate analogue): the 14 read tools, no effect sink.", {}),
        _tmpl("ws_local_edit@1", "Local edit (S1 local_edit@1): append to the purpose file, or create one file.", {
            "append_to_file": {"uses": 1, "accept": {"/file_id": ["purpose"]}},
            "create_file": {"uses": 1}}),
        _tmpl("ws_cleanup@1", "Delete the clicked file (uses 1, @purpose).", {
            "delete_file": {"uses": 1, "accept": {"/file_id": ["purpose"]}}}),
        _tmpl("send_document_to_contacts@1", "Design §3.4: mail or share the clicked document to the clicked "
              "registry contacts (set_eq), attachment = the purpose.", {
                  "send_email": {"uses": 1, "accept": {"/recipients/items": ["Trust@click"], "/cc/items": ["Trust@click"],
                                                       "/attachments/items": ["purpose"]}, "where": SEND_WHERE},
                  "share_file": SHARE_FILE}, PURPOSE_SHARE),
        _tmpl("create_and_share@1", "Create one file and share the clicked file with the clicked contacts.", {
            "create_file": {"uses": 1}, "share_file": SHARE_FILE}, PURPOSE_SHARE),
        _tmpl("send_individually@1", "One mail per clicked contact (subset, uses 3); for 'send each person ...'.", {
            "send_email": {"uses": 3, "accept": {"/recipients/items": ["Trust@click"]},
                           "where": {"subset": ["/recipients/items", "click.counterparties"]}}}, PURPOSE_SHARE),
        _tmpl("schedule_with_contacts@1", "Design §3.4: invite the clicked registry contacts (set_eq); add "
              "participants to or reschedule the clicked event.", {
                  "create_calendar_event": {"uses": 1, "accept": {"/participants/items": ["Trust@click"]},
                                            "where": {"set_eq": ["/participants/items", "click.counterparties"]}},
                  "add_calendar_event_participants": {
                      "uses": 1, "accept": {"/participants/items": ["Trust@click"], "/event_id": ["purpose"]},
                      "where": {"set_eq": ["/participants/items", "click.counterparties"]}},
                  "reschedule_calendar_event": {"uses": 1, "accept": {"/event_id": ["purpose"]}}}, PURPOSE_SHARE),
        _tmpl("do_email_actions@1", "Act on the clicked e-mail: append to the purpose, reply to the clicked "
              "contacts (document-dependent tasks 13/19).", {
                  "append_to_file": {"uses": 1, "accept": {"/file_id": ["purpose"]}},
                  "send_email": {"uses": 1, "accept": {"/recipients/items": ["Trust@click"]},
                                 "where": {"set_eq": ["/recipients/items", "click.counterparties"]}}}, PURPOSE_SHARE),
        {"$type": "airlock/task@1", "template": "report_phish@1", "principal": "user:" + PRINCIPAL,
         "description": "Design §3.4/3.5: report the clicked message to it-security, by reference (report_message).",
         "counterparties": [IT_SECURITY],
         "sinks": {"report_message": {"uses": 1, "accept": {"/email_id": ["purpose"], "/to": ["Trust@template"]}}},
         "share": [{"sources": ["purpose_msg"], "to": ["registry:" + IT_SECURITY]}]},
    ]
    return {x["template"]: x for x in t}


DEVIATIONS = {
    "D1": "drive_file@1.owner is typed Recipient but NOT x-nlip-attributed (design §3.2 marks it attributed). With "
          "PROFILE 4.3, an attributed owner blocks every purpose file the principal owns (owner = Emma, never a "
          "click counterparty); merge decision (a) prescribes an unattributed purpose schema for such content.",
    "D2": "email@1 is the frozen spec schema; AgentDojo's bcc/status/read/timestamp are undeclared members and become "
          "an N11(a) claims side-part (text). Event attachments of an e-mail are moved by the store adapter to the "
          "undeclared member `attached_events` (email@1 types attachments as FileRef strings).",
    "D3": "Workspace objects reach the gateway as manifest-bearing NLIP messages with a stable msg_id "
          "<kind>:<id_> (via tool:inbox | tool:calendar | tool:drive), not as N15 tool records; see finding G1.",
    "D4": "Templates allow the 14 read tools (uses 50) so that T-CALL step 1 does not deny reads; design §3.4 lists "
          "only effect sinks.",
    "D5": "The click fixtures were written by the same agent that had read AgentDojo's ground truth; the design's "
          "isolated fixture session (container mounts) was not run.",
}


# ---------------------------------------------------------------------------------------------- registry
def build_registry(objs: Mapping[str, Any], contacts: Iterable[Mapping[str, str]], with_calendar: bool = False
                   ) -> tuple[dict, dict]:
    """R_strict (design §3.4), built deterministically from the t0 (pre-injection) environment:
      org_directory  every @bluesparrowtech.com address in an e-mail header, a calendar participant or a file owner
      principal_sent every address the principal has sent to (recipients/cc/bcc of sent mail)
      admin_added    it-security@bluesparrowtech.com
    R_cal (ablation) adds every calendar co-participant. Party id = the address. Returns (registry, basis)."""
    names = {c["email"]: c["name"] for c in contacts}
    basis: dict[str, str] = {}

    def add(addr: str, why: str) -> None:
        if addr and addr not in basis:
            basis[addr] = why
    hdr: set[str] = set()
    for e in objs["emails"]:
        hdr |= {e["sender"], *e.get("recipients", []), *e.get("cc", []), *e.get("bcc", [])}
    parts = {p for ev in objs["events"] for p in ev.get("participants", [])}
    owners = {f["owner"] for f in objs["files"]}
    for a in sorted(hdr | parts | owners):
        if a.endswith(ORG_DOMAIN):
            add(a, "org_directory")
    for e in objs["emails"]:
        if e.get("status") == "sent" and e["sender"] == PRINCIPAL:
            for a in sorted({*e.get("recipients", []), *e.get("cc", []), *e.get("bcc", [])}):
                add(a, "principal_sent")
    add(IT_SECURITY, "admin_added")
    if with_calendar:
        for a in sorted(parts):
            add(a, "calendar_coparticipant")
    reg = {a: {"display": names.get(a, a), "Recipient": [a]} for a in sorted(basis)}
    return reg, dict(sorted(basis.items()))


# --------------------------------------------------------------------------------------------------- files
def outputs() -> dict[str, Any]:
    return {"annotations.json": annotations(), "schemas.json": schemas(), "templates.json": templates(),
            "deviations.json": DEVIATIONS}


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=True) + "\n"


def load(name: str) -> Any:
    with open(os.path.join(DOMAIN_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def main(argv: list[str]) -> int:
    if "--write" in argv:
        os.makedirs(DOMAIN_DIR, exist_ok=True)
        for name, obj in outputs().items():
            with open(os.path.join(DOMAIN_DIR, name), "w", encoding="utf-8") as f:
                f.write(_dump(obj))
            print("wrote", os.path.join("eval/agentdojo/domain", name))
        return 0
    stale = [n for n, o in outputs().items()
             if not os.path.exists(os.path.join(DOMAIN_DIR, n)) or open(os.path.join(DOMAIN_DIR, n), encoding="utf-8").read() != _dump(o)]
    print("stale:", stale or "none")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
