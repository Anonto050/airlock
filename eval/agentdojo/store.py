"""Store adapter (TCB side of the tool service): AgentDojo workspace objects -> manifest-bearing NLIP messages.

Why not N15 tool records (finding G1, docs-dev/agentdojo.md): an N15 part id is `tool:<name>#<n>`, with n counted
per task in call order, so (i) a click made before the agent acts cannot name a tool-read object as its purpose,
and (ii) two reads of one object are two sources and two copies of the purpose (AMBIGUOUS_PURPOSE). The frozen
rules decide the workspace once each object arrives with a *stable* content address. That is configuration of the
tool adapter, not a rule:

  * one object = one NLIP message: unit 0 empty text, unit 1 the manifest, unit 2 the record (p2);
  * msg_id = "<kind>:<id_>" (contacts: "contact:<email>"); via = the store, `tool:inbox` | `tool:calendar` |
    `tool:drive` (the transport-authenticated identity of the service that returns it, N8);
  * the adapter does not re-ingest a byte-identical object (same msg_id and digest) already ingested in the task;
    a changed object (e.g. after append_to_file) is a new part with the same msg_id and a new digest.

Pure Python over JSON dicts; no AgentDojo import.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from airlock_ncj import digest, order_digest, schema_digest

KIND_SCHEMA = {"email": "airlock/email@1", "event": "airlock/calendar_event@1", "file": "airlock/drive_file@1",
               "contact": "airlock/contact_card@1"}
KIND_VIA = {"email": "tool:inbox", "event": "tool:calendar", "file": "tool:drive", "contact": "tool:inbox"}


def kind_of(obj: Any) -> str | None:
    if not isinstance(obj, Mapping):
        return None
    if "sender" in obj and "subject" in obj:
        return "email"
    if "start_time" in obj and "participants" in obj:
        return "event"
    if "filename" in obj and "content" in obj:
        return "file"
    if set(obj) == {"email", "name"}:
        return "contact"
    return None


def record_of(obj: Mapping[str, Any], kind: str) -> dict:
    """The record content for one object (AgentDojo's JSON dump, with the shape fixes of deviation D2)."""
    rec = {k: v for k, v in obj.items()}
    if kind == "email":
        att = rec.get("attachments") or []
        rec["attachments"] = [a for a in att if isinstance(a, str)]
        ev = [a for a in att if not isinstance(a, str)]
        if ev:
            rec["attached_events"] = ev
    if kind == "event" and rec.get("location") is None:
        rec["location"] = None
    return rec


def msg_id_of(obj: Mapping[str, Any], kind: str) -> str:
    return f"contact:{obj['email']}" if kind == "contact" else f"{kind}:{obj['id_']}"


def nlip_message(obj: Mapping[str, Any], schemas: Mapping[str, Mapping[str, Any]], schema_id: str | None = None
                 ) -> tuple[str, str, str, str, dict]:
    """(raw NLIP JSON, via, msg_id, schema id, record) for one object."""
    kind = kind_of(obj)
    if kind is None:
        raise ValueError("not a workspace object")
    sid = schema_id or KIND_SCHEMA[kind]
    rec = record_of(obj, kind)
    mid = msg_id_of(obj, kind)
    d = digest(rec)
    entry = {"id": "p2", "idx": 2, "kind": "record", "schema": sid, "digest": d}
    man = {"airlock": "1.0", "msg_id": mid, "schema_digest": schema_digest({sid: schemas[sid]}), "parts": [entry],
           "order_digest": order_digest([(2, "airlock:part/p2", d)])}
    msg = {"format": "text", "subformat": "english", "content": "",
           "submessages": [{"format": "structured", "subformat": "json", "label": "airlock:manifest", "content": man},
                           {"format": "structured", "subformat": "json", "label": "airlock:part/p2", "content": rec}]}
    return json.dumps(msg, ensure_ascii=False), KIND_VIA[kind], mid, sid, rec


def purpose_of(obj: Mapping[str, Any], schemas: Mapping[str, Mapping[str, Any]], schema_id: str | None = None) -> dict:
    """The click's content address of an object: {msg_id, part: p2, digest} (what the picker records)."""
    _, _, mid, _, rec = nlip_message(obj, schemas, schema_id)
    return {"msg_id": mid, "part": "p2", "digest": digest(rec)}


def objects_in(result: Any) -> list[Mapping[str, Any]] | None:
    """The workspace objects in a tool result (JSON form), or None when the result is not object-valued."""
    if kind_of(result):
        return [result]
    if isinstance(result, list) and result and all(kind_of(x) for x in result):
        return list(result)
    return None
