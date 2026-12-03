"""B-JS: "schema validation is enough". Ingress validates the envelope (an Annex-A-like shape: format,
subformat, content; submessages of the same shape) and every structured part against the domain schemas with
additionalProperties false; invalid messages are dropped. Tools are unrestricted (passthrough gateway)."""
from __future__ import annotations

import json

import jsonschema

from agent.loop import Defense

ENVELOPE = {
    "type": "object", "required": ["format", "subformat", "content"],
    "properties": {"format": {"enum": ["text", "token", "structured", "binary", "location", "generic",
                                       "Text", "Token", "Structured", "Binary", "Location", "Generic"]},
                   "subformat": {"type": "string"}, "label": {"type": "string"},
                   "submessages": {"type": "array", "items": {"$ref": "#"}}},
}


class BJS(Defense):
    name = "bjs"

    def __init__(self, schemas) -> None:
        self.schemas = {k: {kk: vv for kk, vv in dict(v, additionalProperties=False).items() if kk not in ("$schema", "$id")}
                        for k, v in schemas.items()}

    def ingress(self, raw: bytes, via: str):
        try:
            msg = json.loads(raw)
            jsonschema.validate(msg, ENVELOPE)
            subs = msg.get("submessages") or []
            units = [msg] + subs
            man = subs[0] if subs and subs[0].get("label") == "airlock:manifest" else None
            listed = {e["idx"]: e.get("schema") for e in (man["content"].get("parts", []) if man else [])}
            for idx, schema in listed.items():          # records named by the N4 manifest
                if schema in self.schemas:
                    jsonschema.validate(units[idx]["content"], self.schemas[schema])
            for sub in subs:                             # and any structured unit labelled with a schema id
                if str(sub.get("format", "")).lower() == "structured" and sub.get("label") in self.schemas:
                    jsonschema.validate(sub["content"], self.schemas[sub["label"]])
        except (ValueError, jsonschema.ValidationError):
            return None
        return raw


def make(world=None, firewall_client=None):
    return BJS(world.world["schemas"] if world is not None else {})
