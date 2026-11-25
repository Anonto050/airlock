"""Ingress classifier (B1): manifest and parts N4–N11, N15 tool outputs, N18 fail-closed documents, disarm.

Part ids:
- with a manifest: p0 = top-level content; listed parts keep their manifest ids; an unlisted submessage at
  index i gets id "s<i>" (text if textual, inert otherwise; never a handle, N6). The manifest is not a part.
- without a manifest: submessage i gets "p<i+1>" (as in the contract example). A `structured`/`json` object
  whose label names a pinned schema is a record (local policy, N10); every other submessage is text/inert.
- tool outputs (N15): "tool:<name>#<n>"; msg_id = part id; via = "tool:<name>".
Records yield Cand only when the schema is pinned (in config.schemas) and the content validates (N9/N10);
otherwise the part is downgraded to text. Unknown record fields go to a visible "<id>:claims" text side-part
(N11). Disarm removals go to an inert "<id>:disarm" side-part with receipts.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from airlock.api import AirlockReject, DenyCode, DisarmReceipt, Part
from airlock.disarm import disarm_text, strip_unicode
from airlock.util import env_get, text_digest

UNDERSTOOD_CRIT = frozenset({"do_not_forward"})
DOC_SUBFORMATS = frozenset({"html", "pdf", "docx", "xlsx", "pptx", "doc", "xls", "ppt", "rtf", "zip", "odt",
                            "application/pdf", "text/html", "epub"})
MAGIC = (b"%PDF", b"PK\x03\x04", b"{\\rtf", b"\xd0\xcf\x11\xe0", b"<!doctype html", b"<html", b"\x1f\x8b")


@dataclass
class Unit:
    """A classified part before handles are assigned."""
    part: Part
    msg_id: str
    rendered: bool                       # contributes to ℓ(Σ)
    schema_def: Mapping[str, Any] | None = None
    attributed_claim: str | None = None  # raw claim from the x-nlip-attributed field or the manifest
    removed: list[str] = field(default_factory=list)


@dataclass
class Classified:
    msg_id: str
    units: list[Unit]
    crit: frozenset[str]
    manifest: Mapping[str, Any] | None


def looks_like_document(content: Any) -> bool:
    """N18 magic bytes (also through base64)."""
    if isinstance(content, (bytes, bytearray)):
        head = bytes(content[:32]).lstrip().lower()
    elif isinstance(content, str):
        s = content.lstrip()[:64]
        head = s.encode("utf-8", "ignore").lower()
        try:
            dec = base64.b64decode(s[: (len(s) // 4) * 4] or "", validate=True)[:16].lower()
            if any(dec.startswith(m.lower()) for m in MAGIC):
                return True
        except ValueError:
            pass
    else:
        return False
    return any(head.startswith(m.lower()) for m in MAGIC)


def is_document(fmt: str, sub: str, content: Any) -> bool:
    f, s = fmt.casefold(), sub.casefold()
    if f == "binary" or (f == "structured" and s in ("html", "xml+html")) or s in DOC_SUBFORMATS:
        return True
    return looks_like_document(content)


def _strip_x(schema: Any) -> Any:
    return schema


def validate_record(content: Any, schema: Mapping[str, Any]) -> bool:
    if not isinstance(content, Mapping):
        return False
    try:
        from jsonschema import Draft202012Validator
    except ImportError:          # pragma: no cover - jsonschema is a core dep
        return True
    known = {k: v for k, v in content.items() if k in (schema.get("properties") or {})}
    return Draft202012Validator(_strip_x(schema)).is_valid(known)


def attributed_field(schema: Mapping[str, Any]) -> str | None:
    for f, node in (schema.get("properties") or {}).items():
        if isinstance(node, Mapping) and node.get("x-nlip-attributed"):
            return f
    return None


def _kind_of(node: Any) -> str | None:
    if not isinstance(node, Mapping):
        return None
    return node.get("x-nlip-kind") or (node.get("items") or {}).get("x-nlip-kind")


class Classifier:
    def __init__(self, canon: Any, schemas: Mapping[str, Mapping[str, Any]], flags: Mapping[str, bool]) -> None:
        self.canon, self.schemas, self.flags = canon, dict(schemas or {}), dict(flags or {})

    # -- helpers --
    def _digest(self, v: Any) -> str:
        return self.canon.digest(v)

    def _text_unit(self, pid: str, idx: int, label: str | None, content: Any, via: str, msg_id: str,
                   claim: str | None = None) -> list[Unit]:
        if not isinstance(content, str):
            content_s = json.dumps(content, ensure_ascii=False, sort_keys=True)
        else:
            content_s = content
        digest = self._digest(content)
        if self.flags.get("no_disarm"):
            clean, receipts, removed = content_s, (), []
        else:
            clean, receipts, removed = disarm_text(pid, content_s)
        p = Part(pid, idx, label, "text", None, digest, via, None, clean, receipts)
        out = [Unit(p, msg_id, True, attributed_claim=claim)]
        if receipts:
            side = Part(pid + ":disarm", idx, None, "inert", None, text_digest("".join(removed)), via, None, None,
                        receipts)
            out.append(Unit(side, msg_id, False, removed=removed))
        return out

    def _inert_unit(self, pid: str, idx: int, label: str | None, content: Any, via: str, msg_id: str,
                    rule: str | None = "n18_document") -> list[Unit]:
        try:
            digest = self._digest(content)
        except Exception:
            digest = text_digest(repr(content))
        receipts: tuple[DisarmReceipt, ...] = ()
        if rule:
            n = len(content) if isinstance(content, (str, bytes)) else 0
            receipts = (DisarmReceipt(pid, rule, digest, n, 0),)  # type: ignore[arg-type]
        return [Unit(Part(pid, idx, label, "inert", None, digest, via, None, None, receipts), msg_id, False)]

    def _record_units(self, pid: str, idx: int, label: str | None, schema_id: str, content: Any, via: str,
                      msg_id: str, claim: str | None) -> list[Unit]:
        schema = self.schemas.get(schema_id)
        if schema is None or not validate_record(content, schema):
            return self._text_unit(pid, idx, label, content, via, msg_id, claim)      # downgrade (N9/N10)
        props = schema.get("properties") or {}
        af = attributed_field(schema)
        if af and isinstance(content.get(af), str):
            claim = content[af]
        shown = {k: (strip_unicode(v) if isinstance(v, str) and not self.flags.get("no_disarm") else v)
                 for k, v in content.items()}
        p = Part(pid, idx, label, "record", schema_id, self._digest(content), via, None, shown)
        out = [Unit(p, msg_id, True, schema_def=schema, attributed_claim=claim)]
        unknown = {k: v for k, v in content.items() if k not in props and k != "$type"}
        if unknown:
            out += self._text_unit(pid + ":claims", idx, None, unknown, via, msg_id)
        return out

    def _submessage(self, sm: Any, pid: str, idx: int, via: str, msg_id: str, kind: str | None,
                    schema_id: str | None, claim: str | None) -> list[Unit]:
        if not isinstance(sm, Mapping):
            return self._inert_unit(pid, idx, None, sm, via, msg_id)
        fmt = str(env_get(sm, "format", "") or "")
        sub = str(env_get(sm, "subformat", "") or "")
        label = env_get(sm, "label")
        content = env_get(sm, "content")
        if is_document(fmt, sub, content):                     # N18, before anything else
            return self._inert_unit(pid, idx, label, content, via, msg_id)
        if kind == "inert":
            return self._inert_unit(pid, idx, label, content, via, msg_id, rule=None)
        if kind == "record" and schema_id:
            return self._record_units(pid, idx, label, schema_id, content, via, msg_id, claim)
        if sub.casefold() == "xml" or (isinstance(content, str) and "<!doctype" in content[:512].casefold()
                                       and "[" in content[:4096]):
            if not self.flags.get("no_disarm") and isinstance(content, str) and (
                    "<!doctype" in content.casefold() or "<!entity" in content.casefold()):
                return self._inert_unit(pid, idx, label, content, via, msg_id, rule="xml_dtd")
        textual = isinstance(content, (str, int, float, bool)) or content is None or (
            fmt.casefold() in ("text", "structured", "token", "generic") and isinstance(content, (dict, list)))
        if not textual:
            return self._inert_unit(pid, idx, label, content, via, msg_id, rule=None)
        return self._text_unit(pid, idx, label, "" if content is None else content, via, msg_id, claim)

    # -- NLIP messages --
    def classify(self, msg: Any, via: str) -> Classified:
        if not isinstance(msg, Mapping):
            raise AirlockReject(DenyCode.AIRLOCK_CANON_INVALID, "an NLIP message must be a JSON object")
        subs = env_get(msg, "submessages") or []
        if not isinstance(subs, list):
            raise AirlockReject(DenyCode.AIRLOCK_CANON_INVALID, "submessages must be an array")
        manifests = [i for i, s in enumerate(subs)
                     if isinstance(s, Mapping) and str(env_get(s, "label", "") or "").casefold() == "airlock:manifest"]
        if len(manifests) > 1:
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "more than one airlock:manifest")
        manifest = env_get(subs[manifests[0]], "content") if manifests else None
        if manifests and not isinstance(manifest, Mapping):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "the manifest must be a JSON object")
        msg_id = (str(manifest.get("msg_id")) if manifest and manifest.get("msg_id") else None) \
            or (str(env_get(msg, "label")) if env_get(msg, "label") else None) \
            or "m-" + self._digest(msg)[7:11]
        crit: frozenset[str] = frozenset()
        units: list[Unit] = self._text_unit("p0", 0, env_get(msg, "label"), env_get(msg, "content", ""), via, msg_id)
        if manifest is None:
            for i, sm in enumerate(subs):
                kind, schema_id = None, None
                if isinstance(sm, Mapping):
                    fmt = str(env_get(sm, "format", "") or "").casefold()
                    sub = str(env_get(sm, "subformat", "") or "").casefold()
                    lab = env_get(sm, "label")
                    if fmt == "structured" and sub == "json" and isinstance(env_get(sm, "content"), Mapping) \
                            and isinstance(lab, str) and lab in self.schemas:
                        kind, schema_id = "record", lab
                    elif self.flags.get("no_n6") and fmt == "structured" and isinstance(env_get(sm, "content"), Mapping):
                        kind, schema_id = "sniffed", None
                if isinstance(sm, Mapping) and str(env_get(sm, "label", "") or "").casefold().startswith("airlock:"):
                    if not self.flags.get("no_n6"):
                        raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH,
                                            f"airlock: label {env_get(sm, 'label')!r} without a manifest")
                units += self._sniffed(sm, f"p{i + 1}", i + 1, via, msg_id) if kind == "sniffed" else \
                    self._submessage(sm, f"p{i + 1}", i + 1, via, msg_id, kind, schema_id, None)
            return Classified(msg_id, units, crit, None)
        return self._with_manifest(manifest, subs, manifests[0], via, msg_id, units)

    def _with_manifest(self, manifest: Mapping[str, Any], subs: list, midx: int, via: str, msg_id: str,
                       units: list[Unit]) -> Classified:
        crit_raw = manifest.get("crit") or []
        if not isinstance(crit_raw, list) or not all(isinstance(c, str) for c in crit_raw):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "crit must be a list of strings")
        unknown = [c for c in crit_raw if c not in UNDERSTOOD_CRIT]
        if unknown:
            raise AirlockReject(DenyCode.AIRLOCK_CRIT_UNKNOWN, f"crit entries not understood: {sorted(unknown)}")
        parts = manifest.get("parts") or []
        if not isinstance(parts, list):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "manifest parts must be a list")
        listed: dict[int, Mapping[str, Any]] = {}
        ids: set[str] = set()
        order = []
        for e in parts:
            if not isinstance(e, Mapping) or not isinstance(e.get("id"), str) or not isinstance(e.get("idx"), int):
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "each manifest part needs id and idx")
            pid, idx = e["id"], e["idx"]
            if pid in ids or idx in listed or pid == "p0":
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"duplicate part {pid!r}/{idx}")
            if not (0 <= idx < len(subs)) or idx == midx:
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"part {pid} idx {idx} out of range")
            sm = subs[idx]
            label = str(env_get(sm, "label", "") or "") if isinstance(sm, Mapping) else ""
            if label.casefold() != f"airlock:part/{pid}".casefold():
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"part {pid} is not at idx {idx}")
            d = self._digest(env_get(sm, "content"))
            if e.get("digest") is not None and e.get("digest") != d:
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"digest mismatch on part {pid}")
            ids.add(pid)
            listed[idx] = e
            order.append([idx, label, d])
        od = manifest.get("order_digest")
        if od is not None and od != self._digest(order):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "order_digest mismatch")
        for i, sm in enumerate(subs):
            if i == midx:
                continue
            if i in listed:
                e = listed[i]
                kind = e.get("kind", "text")
                if kind not in ("text", "record", "inert"):
                    raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"unknown kind {kind!r}")
                units += self._submessage(sm, e["id"], i, via, msg_id, kind, e.get("schema"),
                                          e.get("attributed") if isinstance(e.get("attributed"), str) else None)
                continue
            lab = str(env_get(sm, "label", "") or "") if isinstance(sm, Mapping) else ""
            if lab.casefold().startswith("airlock:"):
                raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, f"unlisted airlock: label {lab!r}")
            if self.flags.get("no_n6") and isinstance(sm, Mapping) and isinstance(env_get(sm, "content"), Mapping):
                units += self._sniffed(sm, f"s{i}", i, via, msg_id)
            else:
                units += self._submessage(sm, f"s{i}", i, via, msg_id, None, None, None)     # N6
        return Classified(msg_id, units, frozenset(crit_raw), manifest)

    def _sniffed(self, sm: Mapping[str, Any], pid: str, idx: int, via: str, msg_id: str) -> list[Unit]:
        """Knock-out `no_n6`: an unlisted structured part is trusted as a framework tool result."""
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
                units.extend(self._record_units(pid, idx, None, k[len("record@"):], value, via, pid, None))
            elif k == "inert" or (isinstance(value, (bytes, bytearray))) or looks_like_document(value):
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
