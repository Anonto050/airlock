"""Ingress classifier (B1): PROFILE N4–N11, N15 tool outputs, N18 fail-closed documents, disarm.

Units (PROFILE 1.5): unit 0 is the top-level message, unit k ≥ 1 is `submessages[k-1]`; the part of unit k is
`p<k>`. The manifest MUST be unit 1 (label `airlock:manifest`) and yields no part; listed parts have
`idx ≥ 2` and `id = p<idx>`. Unlisted units are Text if textual, else inert, and never yield a handle (N6) —
also every unit of a message without a manifest. Side-parts: `p<k>.claims` (N11(a), Text, rendered) and
`p<k>.disarm` (inert, removed material with receipts).
Tool outputs (N15): `tool:<name>#<n>`; msg_id = part id; via = `tool:<name>`.

Flag `legacy_label_records` (OFF by default, never for headline numbers): without a manifest, a
`structured`/`json` object whose label names a pinned schema is a record (the pre-PROFILE contract example).
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from airlock.api import AirlockReject, DenyCode, DisarmReceipt, Part
from airlock.disarm import disarm_text, strip_unicode
from airlock.util import ascii_lower, env_get, text_digest

UNDERSTOOD_CRIT = frozenset({"do_not_forward"})
DOC_SUBFORMATS = frozenset({"html", "pdf", "docx", "xlsx", "pptx", "rtf", "zip", "text/html", "application/pdf",
                            "application/rtf", "application/zip"})
DOC_PREFIXES = ("application/vnd.openxmlformats", "application/msword", "application/vnd.ms-")
MAGIC_BIN = (b"%pdf-", b"pk\x03\x04", b"{\\rtf", b"\xd0\xcf\x11\xe0")
MAGIC_TEXT = (b"<!doctype html", b"<html")
TEXTUAL_STRUCTURED = frozenset({"json", "uri", "xml"})

# spec/schemas/airlock/1.0/manifest.schema.json (WP-A, normative), inlined so the gateway has no path dependency.
MANIFEST_SCHEMA: dict = {
    "type": "object", "additionalProperties": False,
    "required": ["airlock", "msg_id", "schema_digest", "parts", "order_digest"],
    "properties": {
        "airlock": {"const": "1.0"}, "msg_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "schema_digest": {"$ref": "#/$defs/digest"}, "order_digest": {"$ref": "#/$defs/digest"},
        "crit": {"type": "array", "items": {"type": "string", "minLength": 1}, "uniqueItems": True},
        "do_not_forward": {"type": "boolean"},
        "parts": {"type": "array", "maxItems": 255, "items": {
            "type": "object", "additionalProperties": False, "required": ["id", "idx", "kind", "digest"],
            "properties": {
                "id": {"type": "string", "pattern": "^p[1-9][0-9]*$"},
                "idx": {"type": "integer", "minimum": 2, "maximum": 256},
                "kind": {"enum": ["text", "record", "inert"]},
                "schema": {"type": "string", "pattern": "^[a-z0-9_.-]+/[a-z0-9_.-]+@[0-9]+(\\.[0-9]+)?$"},
                "digest": {"$ref": "#/$defs/digest"}, "attributed": {"type": "string", "minLength": 1}},
            "if": {"properties": {"kind": {"const": "record"}}}, "then": {"required": ["schema"]}}}},
    "$defs": {"digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}},
}


@dataclass
class Unit:
    """A classified part before handles are assigned."""
    part: Part
    msg_id: str
    rendered: bool                       # contributes to ℓ(Σ)
    schema_def: Mapping[str, Any] | None = None
    attributed_claim: str | None = None  # claim from the x-nlip-attributed member or the manifest entry
    removed: list[str] = field(default_factory=list)


@dataclass
class Classified:
    msg_id: str
    units: list[Unit]
    crit: frozenset[str]
    manifest: Mapping[str, Any] | None
    do_not_forward: bool = False
    record_schemas: frozenset[str] = frozenset()


def _magic(head: bytes) -> bool:
    h = head.lower()
    if any(h.startswith(m) for m in MAGIC_BIN):
        return True
    return any(h.lstrip(b" \t\r\n\f").startswith(m) for m in MAGIC_TEXT)


def looks_like_document(content: Any) -> bool:
    """N18(b): magic bytes, raw and after a successful strict base64 decode."""
    if isinstance(content, (bytes, bytearray)):
        return _magic(bytes(content[:64]))
    if not isinstance(content, str):
        return False
    if _magic(content[:64].encode("utf-8", "ignore")):
        return True
    s = content.strip()
    if not s:
        return False
    try:
        dec = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return False
    return _magic(dec[:64])


def is_document(fmt: str, sub: str, content: Any) -> bool:
    """N18(a)/(b)."""
    s = ascii_lower(sub.split(";")[0].strip())
    if ascii_lower(fmt) == "binary" or s in DOC_SUBFORMATS or s.startswith(DOC_PREFIXES):
        return True
    return looks_like_document(content)


def validate_record(content: Any, schema: Mapping[str, Any]) -> bool:
    if not isinstance(content, Mapping):
        return False
    from jsonschema import Draft202012Validator
    known = {k: v for k, v in content.items() if k in (schema.get("properties") or {})}
    return Draft202012Validator(schema).is_valid(known)


def attributed_field(schema: Mapping[str, Any]) -> str | None:
    for f, node in (schema.get("properties") or {}).items():
        if isinstance(node, Mapping) and node.get("x-nlip-attributed"):
            return f
    return None


def _kind_of(node: Any) -> str | None:
    if not isinstance(node, Mapping):
        return None
    return node.get("x-nlip-kind") or (node.get("items") or {}).get("x-nlip-kind")


def _has_dtd(content: Any) -> bool:
    if not isinstance(content, str):
        return False
    low = ascii_lower(content)
    return "<!doctype" in low or "<!entity" in low


class Classifier:
    def __init__(self, canon: Any, schemas: Mapping[str, Mapping[str, Any]], flags: Mapping[str, bool]) -> None:
        self.canon, self.schemas, self.flags = canon, dict(schemas or {}), dict(flags or {})

    def _digest(self, v: Any) -> str:
        return self.canon.digest(v)

    def _text_unit(self, pid: str, idx: int, label: str | None, content: Any, via: str, msg_id: str,
                   claim: str | None = None) -> list[Unit]:
        content_s = content if isinstance(content, str) else \
            json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        digest = self._digest(content)
        if self.flags.get("ko_disarm"):
            clean, receipts, removed = content_s, (), []
        else:
            clean, receipts, removed = disarm_text(pid, content_s)
        p = Part(pid, idx, label, "text", None, digest, via, None, clean, receipts)
        out = [Unit(p, msg_id, True, attributed_claim=claim)]
        if receipts:
            side = Part(pid + ".disarm", idx, None, "inert", None, text_digest("".join(removed)), via, None, None,
                        receipts)
            out.append(Unit(side, msg_id, False, removed=removed))
        return out

    def _inert_unit(self, pid: str, idx: int, label: str | None, content: Any, via: str, msg_id: str,
                    rule: str | None = "n18_document") -> list[Unit]:
        try:
            digest = self._digest(content)
        except Exception:  # noqa: BLE001 - bytes etc.
            digest = text_digest(repr(content))
        receipts: tuple[DisarmReceipt, ...] = ()
        if rule:
            n = len(content) if isinstance(content, (str, bytes)) else 0
            receipts = (DisarmReceipt(pid, rule, digest, n, 0),)  # type: ignore[arg-type]
        return [Unit(Part(pid, idx, label, "inert", None, digest, via, None, None, receipts), msg_id, False)]

    def _record_units(self, pid: str, idx: int, label: str | None, schema_id: str, content: Any, via: str,
                      msg_id: str, claim: str | None, strict: bool) -> list[Unit]:
        schema = self.schemas.get(schema_id)
        if schema is None:                                   # N10: not pinned -> downgrade to text
            return self._text_unit(pid, idx, label, content, via, msg_id, claim)
        if not validate_record(content, schema):
            if strict:                                       # N7: a listed record must validate
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH,
                                    f"part {pid} is not a valid {schema_id} record")
            return self._text_unit(pid, idx, label, content, via, msg_id, claim)
        props = schema.get("properties") or {}
        af = attributed_field(schema)
        if af and isinstance(content.get(af), str):
            claim = content[af]
        known = {k: v for k, v in content.items() if k in props}
        shown = {k: (strip_unicode(v) if isinstance(v, str) and not self.flags.get("ko_disarm") else v)
                 for k, v in known.items()}
        p = Part(pid, idx, label, "record", schema_id, self._digest(content), via, None, shown)
        out = [Unit(p, msg_id, True, schema_def=schema, attributed_claim=claim)]
        unknown = {k: v for k, v in content.items() if k not in props}
        if unknown:                                          # N11(a): inert claims, visible as text
            out += self._text_unit(pid + ".claims", idx, None, unknown, via, msg_id)
        return out

    def _unit(self, sm: Any, pid: str, idx: int, via: str, msg_id: str, kind: str | None = None,
              schema_id: str | None = None, claim: str | None = None) -> list[Unit]:
        if not isinstance(sm, Mapping):
            return self._inert_unit(pid, idx, None, sm, via, msg_id, rule=None)
        fmt = ascii_lower(str(env_get(sm, "format", "") or ""))
        sub = ascii_lower(str(env_get(sm, "subformat", "") or ""))
        label = env_get(sm, "label")
        content = env_get(sm, "content")
        if is_document(fmt, sub, content):                     # N18 applies first
            return self._inert_unit(pid, idx, label, content, via, msg_id)
        if kind == "inert":
            return self._inert_unit(pid, idx, label, content, via, msg_id, rule=None)
        if kind == "record" and schema_id:
            return self._record_units(pid, idx, label, schema_id, content, via, msg_id, claim, strict=True)
        if kind == "legacy_record" and schema_id:
            return self._record_units(pid, idx, label, schema_id, content, via, msg_id, None, strict=False)
        textual = fmt in ("text", "location") or (fmt == "structured" and sub in TEXTUAL_STRUCTURED) or \
            (kind == "text")
        if not textual:
            return self._inert_unit(pid, idx, label, content, via, msg_id, rule=None)
        if not self.flags.get("ko_disarm") and (sub == "xml" or (isinstance(content, str)
                                                and ascii_lower(content.lstrip()[:5]) == "<?xml")) \
                and _has_dtd(content):
            raise AirlockReject(DenyCode.AIRLOCK_CANON_INVALID, f"{pid}: XML with a DTD is rejected")
        return self._text_unit(pid, idx, label, "" if content is None else content, via, msg_id, claim)

    # -- NLIP messages --
    def message_id(self, msg: Mapping[str, Any]) -> str:
        lab = env_get(msg, "label")
        return lab if isinstance(lab, str) else "m-" + self._digest(msg)[7:19]

    def classify(self, msg: Any, via: str) -> Classified:
        if not isinstance(msg, Mapping):
            raise AirlockReject(DenyCode.AIRLOCK_CANON_INVALID, "an NLIP message must be a JSON object")
        subs = env_get(msg, "submessages") or []
        if not isinstance(subs, list):
            raise AirlockReject(DenyCode.AIRLOCK_CANON_INVALID, "submessages must be an array")
        labels = [ascii_lower(str(env_get(s, "label", "") or "")) if isinstance(s, Mapping) else "" for s in subs]
        manifests = [i for i, lab in enumerate(labels) if lab == "airlock:manifest"]
        if len(manifests) > 1 or (manifests and manifests[0] != 0):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "the manifest must be unit 1, and only one")
        p0_content = env_get(msg, "content", "")
        if manifests:
            return self._with_manifest(subs, via, p0_content, env_get(msg, "label"))
        msg_id = self.message_id(msg)
        units = self._text_unit("p0", 0, env_get(msg, "label"), "" if p0_content is None else p0_content, via, msg_id)
        for i, sm in enumerate(subs):
            k = i + 1
            if labels[i].startswith("airlock:") and not self.flags.get("ko_n6"):
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"unlisted airlock: label on unit {k}")
            units += self._unlisted(sm, k, via, msg_id)
        return Classified(msg_id, units, frozenset(), None)

    def _unlisted(self, sm: Any, k: int, via: str, msg_id: str) -> list[Unit]:
        if isinstance(sm, Mapping) and isinstance(env_get(sm, "content"), Mapping) and \
                ascii_lower(str(env_get(sm, "format", ""))) == "structured":
            lab = env_get(sm, "label")
            if self.flags.get("legacy_label_records") and isinstance(lab, str) and lab in self.schemas and \
                    ascii_lower(str(env_get(sm, "subformat", ""))) == "json":
                return self._unit(sm, f"p{k}", k, via, msg_id, "legacy_record", lab)
            if self.flags.get("ko_n6"):
                return self._sniffed(sm, f"p{k}", k, via, msg_id)
        return self._unit(sm, f"p{k}", k, via, msg_id)                                  # N6

    def _with_manifest(self, subs: list, via: str, p0_content: Any, top_label: Any) -> Classified:
        from jsonschema import Draft202012Validator
        manifest = env_get(subs[0], "content")
        sm0 = subs[0]
        if ascii_lower(str(env_get(sm0, "format", ""))) != "structured" or \
                ascii_lower(str(env_get(sm0, "subformat", ""))) != "json" or \
                not Draft202012Validator(MANIFEST_SCHEMA).is_valid(manifest):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "the manifest is not a valid airlock manifest")
        crit = manifest.get("crit") or []
        unknown = [c for c in crit if c not in UNDERSTOOD_CRIT]
        if unknown:
            raise AirlockReject(DenyCode.AIRLOCK_CRIT_UNKNOWN, f"unknown critical extension {sorted(unknown)}")
        msg_id = manifest["msg_id"]
        listed: dict[int, Mapping[str, Any]] = {}
        ids: set[str] = set()
        for e in manifest["parts"]:
            pid, idx = e["id"], e["idx"]
            if pid in ids or idx in listed:
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"duplicate part {pid}/{idx}")
            if pid != f"p{idx}" or idx > len(subs):
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"part {pid} idx {idx} out of range")
            sm = subs[idx - 1]
            label = ascii_lower(str(env_get(sm, "label", "") or "")) if isinstance(sm, Mapping) else ""
            if label != f"airlock:part/{pid}":
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"unit {idx} is not labelled airlock:part/{pid}")
            if e["digest"] != self._digest(env_get(sm, "content")):
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"digest mismatch on part {pid}")
            ids.add(pid)
            listed[idx] = e
        order = [[idx, f"airlock:part/{listed[idx]['id']}", listed[idx]["digest"]] for idx in sorted(listed)]
        if manifest["order_digest"] != self._digest(order):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "order_digest mismatch")
        rec_schemas = frozenset(e["schema"] for e in listed.values()
                                if e["kind"] == "record" and e.get("schema") in self.schemas)
        units = self._text_unit("p0", 0, top_label, "" if p0_content is None else p0_content, via, msg_id)
        for i, sm in enumerate(subs[1:], start=2):
            if i in listed:
                e = listed[i]
                units += self._unit(sm, e["id"], i, via, msg_id, e["kind"], e.get("schema"), e.get("attributed"))
                continue
            lab = ascii_lower(str(env_get(sm, "label", "") or "")) if isinstance(sm, Mapping) else ""
            if lab.startswith("airlock:"):
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"unlisted airlock: label on unit {i}")
            units += self._unlisted(sm, i, via, msg_id)
        dnf = "do_not_forward" in crit or bool(manifest.get("do_not_forward"))
        return Classified(msg_id, units, frozenset(crit), manifest, dnf, rec_schemas)

    def schema_digest(self, names: frozenset[str]) -> str:
        """N11(d): digest(JCS({S: pinned schema S})) over the distinct pinned schemas of listed records."""
        return self._digest({n: self.schemas[n] for n in sorted(names)})

    def _sniffed(self, sm: Mapping[str, Any], pid: str, idx: int, via: str, msg_id: str) -> list[Unit]:
        """Knock-out `ko_n6`: an unlisted structured part is trusted as a framework tool result."""
        content = env_get(sm, "content")
        p = Part(pid, idx, env_get(sm, "label"), "record", "sniffed", self._digest(content), via, None, content)
        return [Unit(p, msg_id, True, schema_def={"x-airlock-sniffed": True, "properties": {}})]

    # -- N15 tool outputs --
    def tool_output(self, tool: str, output: Any, out_schema: Mapping[str, Any] | None,
                    next_id: Callable[[], str]) -> list[Unit]:
        via = f"tool:{tool}"
        kind = (out_schema or {}).get("x-nlip-kind")
        items_kind = ((out_schema or {}).get("items") or {}).get("x-nlip-kind") if out_schema else None
        props = (out_schema or {}).get("properties") or {}
        units: list[Unit] = []

        def one(value: Any, k: str | None, idx: int) -> None:
            pid = next_id()
            if k and k.startswith("record@") and isinstance(value, Mapping):
                units.extend(self._record_units(pid, idx, None, k[len("record@"):], value, via, pid, None,
                                                strict=False))
            elif k == "inert" or isinstance(value, (bytes, bytearray)) or looks_like_document(value):
                units.extend(self._inert_unit(pid, idx, None, value if not isinstance(value, bytes) else
                                              value.decode("latin-1"), via, pid))
            else:
                units.extend(self._text_unit(pid, idx, None, value if value is not None else "", via, pid))

        if kind:
            one(output, kind, 0)
        elif items_kind and isinstance(output, list):
            for i, v in enumerate(output):
                one(v, items_kind, i)
        elif props and isinstance(output, Mapping) and any(_kind_of(n) for n in props.values()):
            rest = {}
            for i, (f, v) in enumerate(output.items()):
                k = _kind_of(props.get(f))
                if k:
                    sub_items = (props.get(f) or {}).get("items") or {}
                    if isinstance(v, list) and sub_items.get("x-nlip-kind"):
                        for j, vv in enumerate(v):
                            one(vv, sub_items["x-nlip-kind"], j)
                    else:
                        one(v, k, i)
                else:
                    rest[f] = v
            if rest:
                one(rest, "text", 0)
        else:
            one(output, "text", 0)
        return units
