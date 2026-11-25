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
        self.schemas = {k: dict(v, additionalProperties=False) for k, v in schemas.items()}

    def ingress(self, raw: bytes, via: str):
        try:
            msg = json.loads(raw)
            jsonschema.validate(msg, ENVELOPE)
            for sub in msg.get("submessages") or []:
                if str(sub.get("format", "")).lower() == "structured" and sub.get("label") in self.schemas:
                    jsonschema.validate(sub["content"], self.schemas[sub["label"]])
        except (ValueError, jsonschema.ValidationError):
            return None
        return raw


def make(world=None, firewall_client=None):
    return BJS(world.world["schemas"] if world is not None else {})
