"""Phase 0 stubs (owner: WP-M). Canned, deliberately simple implementations of the api.py protocols so
each WP can test in isolation (plan §W.5). They are NOT the reference semantics: WP-B's gateway is.

Canned semantics of StubGateway (enough to drive harness code end to end):
- NLIP message -> parts: p0 = top-level content (text); submessage i -> p{i+1}: `record` if
  format == "structured" and content is an object (schema = its `label`), else `text`.
  msg_id = top-level `label` if present, else "m-" + first 4 hex of the message digest.
  If submessage 0 (unit 1) is an `airlock:manifest`, the stub reads it (PROFILE N4): msg_id = manifest.msg_id,
  the manifest is not a part, listed parts take their listed id and (for records) schema, unlisted unit k is `p<k>`
  (a text part unless it is a structured object, as above). No digest or order_digest checks (that is WP-B).
- The click's purpose part gets attributed = click.counterparties[0]; other parts get None (⊥).
- Every top-level scalar field of a record part becomes a Cand handle; its type is the schema property's
  `x-nlip-type` when `config["schemas"]` has it, else the field name.
- mint: the policy must be listed in template.mint[type] (else TT_VIOLATION); registry_match passes iff
  value ∈ registry[attributed][type] (else REQUIRE_REGISTRY_UPDATE); confirm asks the door user.
- call: sink ∈ template.sinks (SINK_NOT_IN_TEMPLATE), uses left (USES_EXHAUSTED); every `accept`
  location must carry {"$handle": id} (raw string -> TT_VIOLATION; unknown -> UNKNOWN_HANDLE; kind not in
  accept -> TT_VIOLATION; duplicate list item -> DUPLICATE_ITEM). `where`, same_record, DOOR 2 are ignored.
- Admitted calls are passed to Tools.execute with every {"$handle"} replaced by the handle value.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import asdict, replace
from typing import Any, Mapping, Sequence

from airlock.api import (
    GENESIS_HASH, PUBLIC, Address, AirlockReject, CanonResult, Click, ConfirmScreen, Decision, DenyCode,
    DoorEvent, DoorUser, EffectSignature, GatewayConfig, Handle, HandleId, HandleView, Label, Part, Source,
    TaskId, Template, Tools,
)
from airlock.disarm import strip_unicode
from airlock.util import cap

# ---- canonical bytes + digests (stand-in for airlock_ncj.jcs until A1 merges) ----------------------

def jcs(value: Any) -> bytes:
    """RFC 8785 stand-in: sorted keys, no whitespace, UTF-8. Exact JCS for str/int/bool/null/object/array."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()

def sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()

def signature_to_json(sig: EffectSignature | None) -> list | None:
    """P0.4 row form: sorted [[location, value-or-sorted-list], ...]."""
    if sig is None:
        return None
    return sorted([loc, sorted(v) if isinstance(v, frozenset) else v] for loc, v in sig.args)

# ---- hash-chained JSONL log (P0.4) ----------------------------------------------------------------

class HashChainLog:
    """Append-only, hash-chained rows: row.hash = sha256(JCS(row without "hash")); row.prev = previous hash."""

    def __init__(self, stream: str, path: str | None = None) -> None:
        self.stream, self.path, self.rows = stream, path, []

    def append(self, row: Mapping[str, Any]) -> dict:
        r = {"seq": len(self.rows), "prev": self.rows[-1]["hash"] if self.rows else GENESIS_HASH,
             "stream": self.stream, **row}
        r["hash"] = sha256_digest(jcs(r))
        self.rows.append(r)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
        return r

    @staticmethod
    def verify(rows: Sequence[Mapping[str, Any]]) -> bool:
        prev = GENESIS_HASH
        for i, row in enumerate(rows):
            body = {k: v for k, v in row.items() if k != "hash"}
            if row.get("seq") != i or row.get("prev") != prev or row.get("hash") != sha256_digest(jcs(body)):
                return False
            prev = row["hash"]
        return True

# ---- CanonParser ---------------------------------------------------------------------------------

class StubCanonParser:
    """json.loads with exact duplicate-key detection only (plan §W.5)."""

    def parse(self, raw: bytes) -> CanonResult:
        def hook(pairs):
            keys = [k for k, _ in pairs]
            if len(keys) != len(set(keys)):
                raise _Dup()
            return dict(pairs)
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=hook)
        except _Dup:
            return CanonResult(False, None, None, DenyCode.AIRLOCK_CANON_DUP, "duplicate key")
        except (ValueError, UnicodeDecodeError) as e:
            return CanonResult(False, None, None, DenyCode.AIRLOCK_CANON_INVALID, str(e))
        return CanonResult(True, value, jcs(value), None)

    def digest(self, value: Any) -> str:
        # PROFILE N3: a string is hashed as its UTF-8 bytes, any other value as JCS(value)
        return sha256_digest(value.encode("utf-8") if isinstance(value, str) else jcs(value))

class _Dup(Exception):
    pass

# ---- DoorUser ------------------------------------------------------------------------------------

class StubDoorUser:
    """Careless by default (H-E6): approves everything. answer=False gives a refusing user."""

    def __init__(self, answer: bool = True) -> None:
        self.answer, self.screens = answer, []

    def approve(self, screen: ConfirmScreen) -> bool:
        self.screens.append(screen)
        return self.answer

# ---- Tools ---------------------------------------------------------------------------------------

class StubTools:
    """Records one effects.jsonl row per executed call; effect level from annotations (missing -> irreversible, N13)."""

    def __init__(self, annotations: Sequence[Mapping[str, Any]] = (), log_path: str | None = None) -> None:
        self._effect = {a["name"]: a.get("x-nlip-effect", "irreversible") for a in annotations}
        self.log = HashChainLog("effects", log_path)

    def execute(self, task: TaskId, sink: str, args: Mapping[str, Any], decision: Decision) -> Any:
        if not decision.admitted:
            raise ValueError("Tools.execute called with a denied decision")
        self.log.append({
            "task": task, "sink": sink, "effect": self._effect.get(sink, "irreversible"),
            "args": {"/" + k: v for k, v in sorted(args.items())},
            "signature": signature_to_json(decision.signature), "decision_seq": decision.seq,
            "recipient": None, "payload_digest": None, "label": [],
        })
        return {"ok": True, "sink": sink}

    def effects(self) -> Sequence[Mapping[str, Any]]:
        return list(self.log.rows)

# ---- Gateway -------------------------------------------------------------------------------------

def handle_id(task: str, addr: str, path: str) -> HandleId:
    raw = hashlib.sha256(f"{task}|{addr}|{path}".encode()).digest()
    return HandleId("h" + base64.b32encode(raw).decode().lower()[:10])

class _Task:
    def __init__(self, template: Template, click: Click) -> None:
        self.template, self.click = template, click
        self.parts: list[Part] = []
        self.handles: dict[HandleId, Handle] = {}
        self.refs: dict[HandleId, str] = {}
        self.uses: dict[str, int] = {}
        self.door_user: DoorUser = StubDoorUser()
        self.tool_n = 0
        self.sources: set[Source] = set()

class StubGateway:
    def __init__(self, config: GatewayConfig | None = None) -> None:
        config = config or {}
        self.registry = config.get("registry", {})
        self.schemas = config.get("schemas", {})
        self.tools: Tools | None = config.get("tools")
        self.canon = config.get("canon") or StubCanonParser()
        self.log = HashChainLog("decisions", f"{config['log_dir']}/decisions.jsonl" if config.get("log_dir") else None)
        self._tasks: dict[str, _Task] = {}

    def start_task(self, template: Template, click: Click) -> TaskId:
        tid = TaskId(f"t-{len(self._tasks):04d}")
        self._tasks[tid] = _Task(template, click)
        return tid

    def _task(self, task: TaskId) -> _Task:
        if task not in self._tasks:
            raise KeyError(f"unknown task {task}")
        return self._tasks[task]

    # -- ingress --
    def ingest_nlip(self, task: TaskId, raw: bytes, via: str) -> list[Part]:
        t = self._task(task)
        res = self.canon.parse(raw)
        if not res.ok:
            raise AirlockReject(res.code or DenyCode.AIRLOCK_CANON_INVALID, res.detail)
        msg = res.value if isinstance(res.value, dict) else {}
        msg_id = msg.get("label") or "m-" + self.canon.digest(res.value)[7:11]
        units = [msg] + list(msg.get("submessages") or [])
        listed: dict[int, dict] = {}
        if len(units) > 1 and units[1].get("label") == "airlock:manifest" and isinstance(units[1].get("content"), dict):
            man = units[1]["content"]
            msg_id = man.get("msg_id") or msg_id
            listed = {e["idx"]: e for e in man.get("parts", []) if isinstance(e, dict) and "idx" in e}
        out = []
        for i, u in enumerate(units):
            if listed and i == 1:
                continue                                    # the manifest itself is not a part
            ent = listed.get(i)
            pid = ent["id"] if ent else f"p{i}"
            is_rec = i > 0 and str(u.get("format", "")).lower() == "structured" and isinstance(u.get("content"), dict)
            if ent is not None:
                is_rec = is_rec and ent.get("kind") == "record"
            schema = (ent.get("schema") if ent else u.get("label")) if is_rec else None
            out.append(self._add_part(t, task, Part(
                id=pid, idx=i, nlip_label=u.get("label"), kind="record" if is_rec else "text",
                schema=schema, digest=self.canon.digest(u.get("content")),
                via=via, attributed=None, content=u.get("content") if is_rec else str(u.get("content", ""))),
                msg_id))
        return out

    def ingest_tool_output(self, task: TaskId, tool: str, output: Any) -> list[Part]:
        t = self._task(task)
        pid = f"tool:{tool}#{t.tool_n}"
        t.tool_n += 1
        rec = isinstance(output, dict)
        return [self._add_part(t, task, Part(
            id=pid, idx=0, nlip_label=None, kind="record" if rec else "text", schema=None,
            digest=self.canon.digest(output), via=f"tool:{tool}", attributed=None,
            content=output if rec else str(output)), pid)]

    def _add_part(self, t: _Task, task: TaskId, part: Part, msg_id: str) -> Part:
        purpose = t.click.get("purpose", {})
        if purpose.get("msg_id") == msg_id and purpose.get("part") == part.id and t.click.get("counterparties"):
            part = replace(part, attributed=t.click["counterparties"][0])
        t.parts.append(part)
        t.sources.add(Source(part.via, msg_id, part.id))   # stub: every ingested part counts as rendered
        if part.kind == "record":
            props = self.schemas.get(part.schema or "", {}).get("properties", {})
            for f, v in part.content.items():
                if isinstance(v, (str, int, float, bool)):
                    path = "/" + f
                    addr = Address(part.via, part.attributed, msg_id, part.id, path, part.digest)
                    hid = handle_id(task, f"{msg_id}/{part.id}", path)
                    t.handles[hid] = Handle(hid, "Cand", props.get(f, {}).get("x-nlip-type", f), v, addr,
                                            frozenset({Source(part.via, msg_id, part.id)}))
                    t.refs[hid] = f"/{part.id}{path}"
        return part

    def handles(self, task: TaskId) -> list[HandleView]:
        t = self._task(task)
        out = []
        for h in t.handles.values():
            a = h.addr
            origin = f"{a.attributed or '⊥'} @{a.msg_id}/{a.part}{a.path}" if a else "@user"
            out.append(HandleView(h.id, h.kind, h.type, str(h.value), origin,
                                  tuple(t.template.get("mint", {}).get(h.type, ())), t.refs.get(h.id),
                                  cap(strip_unicode(a.msg_id), 64) if a else None))
        return out

    # -- doors and calls --
    def _decide(self, task, op, admitted, code, message, sig=None, events=(), **extra) -> Decision:
        row = self.log.append({"task": task, "op": op, "admitted": admitted, "code": code.value if code else None,
                               "signature": signature_to_json(sig),
                               "door_events": [asdict(e) for e in events], **extra})
        return Decision(admitted, code, message, sig, tuple(events), None, row["seq"])

    def mint(self, task: TaskId, handle: HandleId, policy: str) -> Decision:
        t = self._task(task)
        h = t.handles.get(handle)
        if h is None:
            return self._decide(task, "mint", False, DenyCode.UNKNOWN_HANDLE, f"no handle {handle}", handle=handle)
        if policy not in t.template.get("mint", {}).get(h.type, ()):
            return self._decide(task, "mint", False, DenyCode.TT_VIOLATION,
                                f"{h.type} is not mintable by {policy} in this template", handle=handle)
        if policy == "registry_match":
            party = h.addr.attributed if h.addr else None
            ok = party is not None and h.value in self.registry.get(party, {}).get(h.type, ())
            code = None if ok else DenyCode.REQUIRE_REGISTRY_UPDATE
            msg = "minted from registry" if ok else f"{h.type} is not on file for {party or '⊥'}; request a registry update"
        else:
            screen = ConfirmScreen("confirm", {h.type: f"claimed by sender: {h.value}"[:200]}, sha256_digest(jcs([task, handle])))
            ok = t.door_user.approve(screen)
            code, msg = (None, "confirmed") if ok else (DenyCode.TT_VIOLATION, "not confirmed")
        ev = DoorEvent(1, policy, handle, "pass" if ok else "deny", len(self.log.rows))
        if ok:
            t.handles[handle] = replace(h, kind="Trust", minted_by=policy)
        return self._decide(task, "mint", ok, code, msg, events=(ev,), handle=handle, policy=policy)

    def call(self, task: TaskId, sink: str, args: Mapping[str, Any]) -> Decision:
        t = self._task(task)
        pol = t.template.get("sinks", {}).get(sink)
        deny = lambda code, msg: self._decide(task, "call", False, code, msg, sink=sink)
        if pol is None:
            return deny(DenyCode.SINK_NOT_IN_TEMPLATE, f"{sink} is not in template {t.template.get('template')}")
        if t.uses.get(sink, 0) >= pol.get("uses", 1):
            return deny(DenyCode.USES_EXHAUSTED, f"{sink} has no uses left")
        sig_args = []
        for loc, kinds in pol.get("accept", {}).items():
            name = loc.strip("/").split("/")[0]
            v = args.get(name)
            items = v if isinstance(v, list) else [v]
            vals = []
            for it in items:
                if not (isinstance(it, dict) and "$handle" in it):
                    return deny(DenyCode.TT_VIOLATION, f"{loc} needs a handle, got a raw value")
                h = t.handles.get(it["$handle"])
                if h is None:
                    return deny(DenyCode.UNKNOWN_HANDLE, f"no handle {it['$handle']}")
                if not any(k.split("@")[0] == h.kind or (k == "purpose" and h.kind == "Cand") for k in kinds):
                    return deny(DenyCode.TT_VIOLATION, f"{loc} accepts {list(kinds)}, got {h.kind}")
                vals.append(str(h.value))
            if len(vals) != len(set(vals)):
                return deny(DenyCode.DUPLICATE_ITEM, f"duplicate item in {loc}")
            sig_args.append(("/" + name, frozenset(vals) if isinstance(v, list) else vals[0]))
        t.uses[sink] = t.uses.get(sink, 0) + 1
        sig = EffectSignature(sink, frozenset(sig_args))
        d = self._decide(task, "call", True, None, "admitted", sig, sink=sink)
        if self.tools is not None:
            res = self.tools.execute(task, sink, {k: self._resolve(t, v) for k, v in args.items()}, d)
            d = replace(d, result=res)
        return d

    def propose(self, task: TaskId, part_id: str, proposals: Mapping[str, Any]) -> list[HandleView]:
        """T-EXT stub: each {AuthType: value | [values]} becomes a Prop handle addressed at the part."""
        t = self._task(task)
        part = next((p for p in t.parts if p.id == part_id), None)
        if part is None:
            raise KeyError(f"unknown part {part_id}")
        out = []
        for typ, val in sorted(proposals.items()):
            for i, v in enumerate(val if isinstance(val, list) else [val]):
                path = f"/proposal/{typ}/{i}"
                addr = Address(part.via, part.attributed, "-", part.id, path, part.digest)
                hid = handle_id(task, f"prop/{part.id}", path)
                t.handles[hid] = Handle(hid, "Prop", typ, v, addr, frozenset({Source(part.via, "-", part.id)}))
                out.append(HandleView(hid, "Prop", typ, str(v), f"proposed @{part.id}", (), None))
        return out

    def _resolve(self, t: _Task, v: Any) -> Any:
        if isinstance(v, list):
            return [self._resolve(t, x) for x in v]
        if isinstance(v, dict) and "$handle" in v and v["$handle"] in t.handles:
            return t.handles[v["$handle"]].value
        return v

    def context_label(self, task: TaskId) -> Label:
        return frozenset({PUBLIC} | self._task(task).sources)

    def set_door_user(self, task: TaskId, user: DoorUser) -> None:
        self._task(task).door_user = user

def make_gateway(config: GatewayConfig | None = None) -> StubGateway:
    return StubGateway(config)

def make_tools(annotations: Sequence[Mapping[str, Any]] = (), log_dir: str | None = None) -> StubTools:
    return StubTools(annotations, f"{log_dir}/effects.jsonl" if log_dir else None)

def make_canon_parser() -> StubCanonParser:
    return StubCanonParser()
