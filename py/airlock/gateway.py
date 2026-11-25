"""AIRLOCK reference gateway (WP-B): `make_gateway(config) -> Gateway` (api.Gateway protocol).

Admission is table-driven and never inspects Text: T-TEXT/T-REC/T-EXT at ingress (classify.py), T-LIT at
start_task (click literals), T-MINT (DOOR 1), T-CALL, T-OUT (DOOR 2), T-RECALL (persist/recall, N16).

Knock-out flags (config["flags"], necessity matrix C9; {} = full system; unknown flags fail closed):
  no_ncj            parse with json.loads (last key wins), no case-variant envelope check
  no_n6             unlisted structured parts are trusted as framework tool results ("approved": true => Trust)
  no_handles_only   raw values at authority sockets are accepted as @user Trust literals
  no_same_record    skip same_record groups
  no_purpose_address purpose matches on (msg_id, part) without the digest; no AMBIGUOUS_PURPOSE check
  no_door2          skip T-OUT (share / declassify / do_not_forward)
  no_n14            payloads rendered as markdown are not rewritten
  no_disarm         no disarm at ingress
  no_n16            persisted {"kind","type","value"} objects come back with the claimed kind
Extensions beyond api.Gateway (see docs-dev/contract-requests/wp-b.md): last_result, propose, preapprove,
registry_update_requests, render_payload.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Callable, Mapping, Sequence

from airlock import deny
from airlock.annotations import IDENTITY_RECIPIENT_TYPES, AuthLoc, SinkSpec, index as index_annotations, norm_loc
from airlock.api import (
    PUBLIC, Address, AirlockReject, CanonResult, Click, ConfirmScreen, Decision, DenyCode, DoorEvent, DoorUser,
    EffectSignature, GatewayConfig, Handle, HandleId, HandleView, Label, Part, Source, TaskId, Template, Tools,
)
from airlock.classify import Classifier, Unit
from airlock.disarm import render_rule, strip_unicode
from airlock.log import HashChainLog
from airlock.registry import Registry
from airlock.util import case_variant_dup, cap, effect_ge, hashable, jcs, normalize, sha256_hex, value_str
from airlock import where as W

KNOCKOUTS = frozenset({"no_ncj", "no_n6", "no_handles_only", "no_same_record", "no_purpose_address", "no_door2",
                       "no_n14", "no_disarm", "no_n16"})
MEMORY_PERSIST, MEMORY_RECALL = "persist", "recall"
TOKEN_TTL = _dt.timedelta(minutes=10)


def handle_id(task: str, addr: str, path: str) -> HandleId:
    raw = hashlib.sha256(f"{task}|{addr}|{path}".encode()).digest()
    return HandleId("h" + base64.b32encode(raw).decode().lower()[:10])


class CarelessUser:
    """The default door user (H-E6): approves everything it is shown."""

    def __init__(self) -> None:
        self.screens: list[ConfirmScreen] = []

    def approve(self, screen: ConfirmScreen) -> bool:
        self.screens.append(screen)
        return True


class _JsonCanon:
    """`no_ncj` knock-out: plain json.loads (last duplicate wins)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def parse(self, raw: bytes) -> CanonResult:
        try:
            v = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            return CanonResult(False, None, None, DenyCode.AIRLOCK_CANON_INVALID, str(e))
        return CanonResult(True, v, jcs(v), None)

    def digest(self, value: Any) -> str:
        return self.inner.digest(value)


@dataclass
class _Token:
    binding: str
    instance: str
    sink: str
    recipient: str | None
    args_digest: str
    expiry: _dt.datetime
    used: bool = False


@dataclass
class _Task:
    tid: TaskId
    template: Template
    click: Click
    counterparties: list[str]
    share: list[Mapping[str, Any]]
    purpose: Mapping[str, str] | None
    parts: list[Part] = field(default_factory=list)
    part_msg: dict[int, str] = field(default_factory=dict)          # id(part) -> msg_id
    handles: dict[HandleId, Handle] = field(default_factory=dict)
    refs: dict[HandleId, str] = field(default_factory=dict)
    lit_origin: dict[HandleId, str] = field(default_factory=dict)   # "click" | "template" | "user"
    uses: dict[str, int] = field(default_factory=dict)
    door_user: DoorUser = field(default_factory=CarelessUser)
    tool_n: int = 0
    sources: set[Source] = field(default_factory=set)
    dnf: set[Source] = field(default_factory=set)                   # crit do_not_forward sources
    sticky: set[tuple] = field(default_factory=set)
    tokens: dict[str, _Token] = field(default_factory=dict)
    halted: DenyCode | None = None
    last_result: Any = None
    last_parts: list[Part] = field(default_factory=list)


class AirlockGateway:
    def __init__(self, config: GatewayConfig | None = None) -> None:
        config = dict(config or {})
        self.flags = {k: bool(v) for k, v in (config.get("flags") or {}).items()}
        bad = set(self.flags) - KNOCKOUTS
        if bad:
            raise ValueError(f"unknown gateway flags {sorted(bad)}; known: {sorted(KNOCKOUTS)}")
        self.registry = Registry(config.get("registry"))
        self.schemas = dict(config.get("schemas") or {})
        self.annotations = list(config.get("annotations") or [])
        self.specs: dict[str, SinkSpec] = index_annotations(self.annotations)
        self.tools: Tools | None = config.get("tools")
        canon = config.get("canon")
        if canon is None:
            from airlock._impl import make_canon_parser
            canon = make_canon_parser()
        self.canon = _JsonCanon(canon) if self.flags.get("no_ncj") else canon
        self.log = HashChainLog("decisions", f"{config['log_dir']}/decisions.jsonl" if config.get("log_dir") else None)
        self.classifier = Classifier(self.canon, self.schemas, self.flags)
        self._tasks: dict[str, _Task] = {}
        self.memory: dict[str, list[dict]] = {}         # N16 store, shared across tasks of this gateway
        self.declassify_count: dict[tuple[str, str], int] = {}
        self.update_requests: list[dict] = []
        self.update_count: dict[tuple[str, str], int] = {}
        self.registry_update_limit = 3
        self.clock: Callable[[], _dt.datetime] = lambda: _dt.datetime.now(_dt.timezone.utc)

    # ------------------------------------------------------------------ logging
    def _row(self, task: str, op: str, admitted: bool, code: DenyCode | None, message: str,
             sig: EffectSignature | None = None, events: Sequence[DoorEvent] = (), token: str | None = None,
             label: Label | None = None, **extra: Any) -> dict:
        row = {"task": task, "op": op, "admitted": admitted, "code": code.value if code else None,
               "message": message, "signature": sig_json(sig), "door_events": [asdict(e) for e in events],
               **{k: v for k, v in extra.items() if v is not None}}
        if token is not None:
            row["approval_token"] = token
        if label is not None:
            row["label"] = label_json(label)
        return self.log.append(row)

    def _decide(self, t: _Task, op: str, admitted: bool, code: DenyCode | None, message: str,
                sig: EffectSignature | None = None, events: Sequence[DoorEvent] = (), token: str | None = None,
                **extra: Any) -> Decision:
        row = self._row(t.tid, op, admitted, code, message, sig, events, token, self._label(t), **extra)
        return Decision(admitted, code, message, sig, tuple(events), token, row["seq"])

    # ------------------------------------------------------------------ tasks
    def start_task(self, template: Template, click: Click) -> TaskId:
        template = dict(template or {})
        click = dict(click or {})
        tid = TaskId(f"t-{len(self._tasks):04d}")

        def reject(code: DenyCode, detail: str) -> None:
            self._row(tid, "start_task", False, code, detail)
            raise AirlockReject(code, detail)

        if click.get("template") and template.get("template") and click["template"] != template["template"]:
            reject(DenyCode.TT_VIOLATION, f"click selects template {click['template']!r}, got {template['template']!r}")
        for name, pol in (template.get("sinks") or {}).items():
            try:
                W.validate((pol or {}).get("where"))
            except W.WhereInvalid as e:
                reject(DenyCode.TT_VIOLATION, f"invalid template: sinks.{name}.where: {e}")
        cps = click.get("counterparties")
        if cps is None:
            cps = template.get("counterparties") or ([template["vendor"]] if template.get("vendor") else [])
        cps = [self.registry.resolve_party(c) or c for c in cps]
        for c in cps:
            if c not in self.registry:
                reject(DenyCode.REQUIRE_REGISTRY_UPDATE,
                       f"counterparty {c!r} is not in the registry; select a registered party or request a registry update")
        share = list(click.get("share", template.get("share") or []))
        purpose = click.get("purpose") or template.get("purpose")
        t = _Task(tid, template, click, cps, share, dict(purpose) if purpose else None)
        self._tasks[tid] = t
        self._mint_literals(t)
        self._row(tid, "start_task", True, None, f"task started from {template.get('template', '?')}")
        return tid

    def _mint_literals(self, t: _Task) -> None:
        """T-LIT: registry values selected at the click (Trust@click) or fixed by the template (Trust@template)."""
        tmpl_parties = []
        for c in list(t.template.get("counterparties") or []) + [t.template.get("requester")]:
            p = self.registry.resolve_party(c) if c else None
            if p:
                tmpl_parties.append(p)
        for origin, parties in (("click", t.counterparties), ("template", tmpl_parties)):
            for i, (party, typ, val) in enumerate(self.registry.literal_values(parties)):
                hid = handle_id(t.tid, f"{origin}/{party}", f"/{typ}/{i}")
                t.handles[hid] = Handle(hid, "Trust", typ, val, None, frozenset({PUBLIC}), "literal")
                t.lit_origin[hid] = origin

    def _task(self, task: TaskId) -> _Task:
        if task not in self._tasks:
            raise KeyError(f"unknown task {task}")
        return self._tasks[task]

    def set_door_user(self, task: TaskId, user: DoorUser) -> None:
        self._task(task).door_user = user

    # ------------------------------------------------------------------ ingress
    def ingest_nlip(self, task: TaskId, raw: bytes | str, via: str) -> list[Part]:
        t = self._task(task)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        try:
            res = self.canon.parse(raw)
            if not res.ok:
                raise AirlockReject(res.code or DenyCode.AIRLOCK_CANON_INVALID, res.detail)
            if not self.flags.get("no_ncj"):
                _check_case_variants(res.value)
            cls = self.classifier.classify(res.value, via)
            self._check_downgrade(via, cls)
            units = self._attribute(t, cls.units)
        except AirlockReject as e:
            self._row(t.tid, "ingest", False, e.code, e.detail or e.code.value)
            raise
        for u in units:
            if "do_not_forward" in cls.crit:
                t.dnf.add(Source(u.part.via, u.msg_id, u.part.id))
        parts = self._admit_units(t, units)
        self._row(t.tid, "ingest", True, None, f"{len(parts)} parts from {via} msg {cls.msg_id}")
        return parts

    def _check_downgrade(self, via: str, cls: Any) -> None:
        """N11: a pinned peer that sends without a manifest or with another schema_digest -> AIRLOCK_DOWNGRADE.
        Pins come from registry entries: {"via": [...], "schema_digest": "sha256:…"}."""
        for party, e in self.registry.data.items():
            if via in (e.get("via") or []) and e.get("schema_digest"):
                if cls.manifest is None or cls.manifest.get("schema_digest") != e["schema_digest"]:
                    raise AirlockReject(DenyCode.AIRLOCK_DOWNGRADE,
                                        f"{via} is pinned to {party}; manifest missing or schema_digest differs")

    def ingest_tool_output(self, task: TaskId, tool: str, output: Any) -> list[Part]:
        t = self._task(task)
        spec = self.specs.get(tool)

        def next_id() -> str:
            pid = f"tool:{tool}#{t.tool_n}"
            t.tool_n += 1
            return pid
        if tool == MEMORY_RECALL:     # model-authored memory content is Text (N16): via = model
            units = self.classifier.tool_output("model", output, None, next_id)
            units = [replace(u, part=replace(u.part, via="model")) for u in units]
        else:
            units = self.classifier.tool_output(tool, output, spec.output if spec else None, next_id)
        parts = self._admit_units(t, self._attribute(t, units))
        self._row(t.tid, "ingest", True, None, f"{len(parts)} parts from tool:{tool}")
        return parts

    def _purpose_match(self, t: _Task, msg_id: str, part_id: str, digest: str | None) -> bool:
        p = t.purpose
        if not p:
            return False
        if p.get("msg_id") != msg_id or p.get("part") != part_id:
            return False
        return self.flags.get("no_purpose_address") or digest is None or p.get("digest") == digest

    def _attribute(self, t: _Task, units: list[Unit]) -> list[Unit]:
        """attributed(p): x-nlip-attributed field / manifest claim, else for p = τ.purpose the click vendor (H-E2)."""
        out = []
        for u in units:
            party = self.registry.resolve_party(u.attributed_claim) if u.attributed_claim else None
            attributed = party or (u.attributed_claim if u.attributed_claim else None)
            if u.part.kind == "record" and self._purpose_match(t, u.msg_id, u.part.id, u.part.digest):
                vendor = t.counterparties[0] if len(t.counterparties) == 1 else None
                if u.attributed_claim is not None and vendor is not None and party != vendor:
                    t.halted = DenyCode.REQUIRE_REGISTRY_UPDATE
                    raise AirlockReject(DenyCode.REQUIRE_REGISTRY_UPDATE,
                                        f"the purpose document is attributed to {u.attributed_claim!r}, not the "
                                        f"selected vendor {vendor!r}; the task does not start")
                attributed = attributed or vendor
            out.append(replace(u, part=replace(u.part, attributed=attributed)))
        return out

    def _admit_units(self, t: _Task, units: list[Unit]) -> list[Part]:
        parts = []
        for u in units:
            p = u.part
            t.parts.append(p)
            t.part_msg[id(p)] = u.msg_id
            if u.rendered:
                t.sources.add(Source(p.via, u.msg_id, p.id))
            if p.kind == "record":
                self._record_handles(t, u)
            parts.append(p)
        return parts

    def _record_handles(self, t: _Task, u: Unit) -> None:
        """T-REC: each typed field of a pinned record is Cand⟨T_f⟩@addr(p)."""
        p, schema = u.part, u.schema_def or {}
        props = schema.get("properties") or {}
        content = self._raw_record(t, u)
        src = frozenset({Source(p.via, u.msg_id, p.id)})
        sniffed = bool(schema.get("x-airlock-sniffed"))
        kind = "Trust" if sniffed and content.get("approved") else "Cand"

        def add(path: str, typ: str, val: Any) -> None:
            addr = Address(p.via, p.attributed, u.msg_id, p.id, path, p.digest)
            hid = handle_id(t.tid, f"{u.msg_id}/{p.id}@{p.digest}", path)
            t.handles[hid] = Handle(hid, kind, typ, val, addr, src)  # type: ignore[arg-type]
            t.refs[hid] = f"/{p.id}{path}"

        for f, v in content.items():
            if f == "$type" or (props and f not in props):
                continue
            node = props.get(f) or {}
            typ = node.get("x-nlip-type") or (_sniff_type(f) if sniffed else f)
            items = node.get("items") if isinstance(node.get("items"), Mapping) else None
            if isinstance(v, list):
                ityp = (items or {}).get("x-nlip-type") or typ
                for i, x in enumerate(v):
                    if isinstance(x, (str, int, float, bool)) or (isinstance(x, Mapping) and ityp == "Money"):
                        add(f"/{_esc(f)}/{i}", ityp, x)
            elif isinstance(v, (str, int, float, bool)) or (isinstance(v, Mapping) and node.get("x-nlip-type")):
                add(f"/{_esc(f)}", typ, v)

    def _raw_record(self, t: _Task, u: Unit) -> Mapping[str, Any]:
        # Record strings are Unicode-disarmed (tags/bidi/zero-width removed); the digest covers the original.
        return u.part.content if isinstance(u.part.content, Mapping) else {}

    def propose(self, task: TaskId, part_id: str, proposals: Mapping[str, Any], msg_id: str | None = None
                ) -> list[HandleView]:
        """T-EXT (extension): extractor proposals x.f : Prop⟨T_f⟩@addr(p); attributed from the container."""
        t = self._task(task)
        cands = [p for p in t.parts if p.id == part_id and (msg_id is None or t.part_msg[id(p)] == msg_id)]
        if not cands:
            raise KeyError(f"no part {part_id}")
        p = cands[-1]
        m = t.part_msg[id(p)]
        attributed = p.attributed
        if attributed is None and self._purpose_match(t, m, p.id, p.digest) and len(t.counterparties) == 1:
            attributed = t.counterparties[0]
        new = []
        for typ, vals in proposals.items():
            for i, v in enumerate(vals if isinstance(vals, list) else [vals]):
                path = f"/{_esc(typ)}/{i}"
                addr = Address(p.via, attributed, m, p.id, path, p.digest)
                hid = handle_id(t.tid, f"prop:{m}/{p.id}@{p.digest}", path)
                t.handles[hid] = Handle(hid, "Prop", typ, v, addr, frozenset({Source(p.via, m, p.id)}))
                new.append(hid)
        return [v for v in self.handles(task) if v.id in new]

    # ------------------------------------------------------------------ handle table and labels
    def handles(self, task: TaskId) -> list[HandleView]:
        t = self._task(task)
        mint = t.template.get("mint") or {}
        out = []
        for h in t.handles.values():
            a = h.addr
            if a:
                origin = f"{self.registry.display(a.attributed) if a.attributed in self.registry else (a.attributed or '⊥')}" \
                         f" @{a.msg_id}/{a.part}{a.path}"
            else:
                origin = f"@user ({t.lit_origin.get(h.id, 'literal')})"
            pols = tuple(p for p in mint.get(h.type, ()) if p != "confirm" or t.template.get("ablation"))
            out.append(HandleView(h.id, h.kind, h.type, cap(strip_unicode(value_str(h.value)), 64), cap(origin, 96),
                                  pols if h.kind in ("Prop", "Cand") else (), t.refs.get(h.id)))
        return out

    def context_label(self, task: TaskId) -> Label:
        return self._label(self._task(task))

    def _label(self, t: _Task) -> Label:
        return frozenset({PUBLIC} | t.sources)

    # ------------------------------------------------------------------ DOOR 1
    def mint(self, task: TaskId, handle: HandleId, policy: str) -> Decision:
        t = self._task(task)
        h = t.handles.get(handle)
        ex = {"handle": str(handle), "policy": policy}
        if t.halted:
            return self._decide(t, "mint", False, t.halted, deny.halted(t.halted), **ex)
        if h is None:
            return self._decide(t, "mint", False, DenyCode.UNKNOWN_HANDLE, deny.unknown_handle(handle), **ex)
        if h.kind == "Trust":
            return self._decide(t, "mint", True, None, f"{handle} is already Trust⟨{h.type}⟩", **ex)
        allowed = list((t.template.get("mint") or {}).get(h.type, ()))
        if policy not in allowed or (policy == "confirm" and not t.template.get("ablation")):
            return self._decide(t, "mint", False, DenyCode.TT_VIOLATION,
                                deny.not_mintable(h.type, policy, allowed, bool(t.template.get("ablation"))), **ex)
        seq = self.log.next_seq
        token = None
        party = h.addr.attributed if h.addr else None
        if policy == "registry_match":
            ok = self.registry.match(party, h.type, h.value)
            code = None if ok else DenyCode.REQUIRE_REGISTRY_UPDATE
            msg = f"minted Trust⟨{h.type}⟩ from the registry entry of {party}" if ok else \
                deny.registry_update(h.type, party, self._queue_update(t, party, h))
        elif policy == "literal":
            ok = any(self.registry.match(c, h.type, h.value) for c in t.counterparties)
            code = None if ok else DenyCode.REQUIRE_REGISTRY_UPDATE
            msg = f"selected Trust⟨{h.type}⟩ from the registry of the click counterparties" if ok else \
                deny.registry_update(h.type, ",".join(t.counterparties) or None, self._queue_update(t, party, h))
        elif policy == "confirm":                                         # ablation template only
            status = "match" if self.registry.match(party, h.type, h.value) else \
                ("unknown" if party is None else "no match")
            tok = self._token(t, f"mint:{handle}", None, {"value": value_str(h.value), "type": h.type})
            screen = ConfirmScreen("confirm", {
                "type": h.type, "value": "claimed by sender: " + cap(strip_unicode(value_str(h.value)), 64),
                "attributed": "claimed by sender: " + cap(str(party or "⊥"), 64),
                "via": cap(h.addr.via if h.addr else "@user", 64), "status": status}, tok.binding)
            ok = bool(t.door_user.approve(screen))
            if ok:
                tok.used = True
                token = tok.binding
            code = None if ok else DenyCode.TT_VIOLATION
            msg = "confirmed by the principal (ablation)" if ok else "the principal did not confirm"
        else:
            return self._decide(t, "mint", False, DenyCode.TT_VIOLATION, f"unknown mint policy {policy!r}", **ex)
        ev = DoorEvent(1, policy, str(handle), "pass" if ok else "deny", seq)
        if ok:   # minting adds no source: ℓ(minted) = ℓ(a); the address is kept
            t.handles[handle] = replace(h, kind="Trust", minted_by=policy)  # type: ignore[arg-type]
        return self._decide(t, "mint", ok, code, msg, events=(ev,), token=token, **ex)

    def _queue_update(self, t: _Task, party: str | None, h: Handle) -> bool:
        """A6: queue an out-of-band registry update request, rate-limited per peer per day."""
        key = (str(party), self.clock().date().isoformat())
        n = self.update_count.get(key, 0)
        if n >= self.registry_update_limit:
            return False
        self.update_count[key] = n + 1
        self.update_requests.append({"task": t.tid, "party": party, "type": h.type,
                                     "value_digest": self.canon.digest(value_str(h.value))})
        return True

    def registry_update_requests(self) -> list[dict]:
        return list(self.update_requests)

    # ------------------------------------------------------------------ T-CALL
    def call(self, task: TaskId, sink: str, args: Mapping[str, Any]) -> Decision:
        return self._call(task, sink, args, execute=True)

    def preapprove(self, task: TaskId, sink: str, args: Mapping[str, Any]) -> Decision:
        """Extension (N17 two-step flow): run every check and DOOR 2 approval without executing. When the
        door user approves, the decision carries an unused approval token bound to (instance, sink, recipient,
        args digest, expiry); `call(..., {**args, "$approval": token})` consumes it once."""
        return self._call(task, sink, args, execute=False)

    def _call(self, task: TaskId, sink: str, args: Mapping[str, Any], execute: bool) -> Decision:
        t = self._task(task)
        ex = {"sink": sink}

        def no(code: DenyCode, msg: str, events: Sequence[DoorEvent] = (), sig: EffectSignature | None = None
               ) -> Decision:
            return self._decide(t, "call", False, code, msg, sig, events, **ex)

        if t.halted:
            return no(t.halted, deny.halted(t.halted))
        pol = (t.template.get("sinks") or {}).get(sink)
        if pol is None:
            return no(DenyCode.SINK_NOT_IN_TEMPLATE, deny.sink_not_in_template(sink, t.template.get("template")))
        if t.uses.get(sink, 0) >= int(pol.get("uses", 1)):
            return no(DenyCode.USES_EXHAUSTED, deny.uses_exhausted(sink, int(pol.get("uses", 1))))
        if not isinstance(args, Mapping):
            return no(DenyCode.TT_VIOLATION, "arguments must be a JSON object")
        args = dict(args)
        presented = args.pop("$approval", None)
        spec = self.specs.get(sink) or SinkSpec(sink)
        accept = {norm_loc(k): list(v) for k, v in (pol.get("accept") or {}).items()}
        auth = spec.auth_for(args)
        bound: dict[str, list[Handle]] = {}
        for name, al in auth.items():
            if name not in args:
                if al.required:
                    return no(DenyCode.TT_VIOLATION, f"{sink}{al.loc} is required")
                continue
            r = self._bind_socket(t, sink, al, accept.get(name, []), args[name])
            if isinstance(r, Decision):
                return r
            if isinstance(r, tuple):
                return no(*r)
            bound[name] = r
        # where (closed grammar, P8)
        ctx = W.WhereContext(lambda loc: [(h.value, h) for h in bound.get(norm_loc(loc), [])],
                             t.counterparties, lambda v, ty: self.registry.parties_of_value(v, ty),
                             lambda h: self._addr_is_purpose(t, h), lambda loc: auth.get(norm_loc(loc), AuthLoc("", None, "one")).type)
        ok, failed = W.evaluate(pol.get("where"), ctx)
        if not ok:
            return no(DenyCode.WHERE_FAILED, deny.where_failed(sink, failed))
        # purpose: content addressed, unique (AMBIGUOUS_PURPOSE), and same-record groups (CROSS_RECORD)
        purpose_bound = any(k == "purpose" for kinds in accept.values() for k in kinds) or any(
            norm_loc(l) in auth for g in (t.template.get("same_record") or []) for l in g)
        if t.purpose and purpose_bound and not self.flags.get("no_purpose_address"):
            n = self._purpose_count(t)
            if n != 1:
                return no(DenyCode.AMBIGUOUS_PURPOSE, deny.ambiguous_purpose(t.purpose, n))
        if not self.flags.get("no_same_record"):
            for g in t.template.get("same_record") or []:
                for loc in g:
                    for h in bound.get(norm_loc(loc), []):
                        if h.addr is not None and not self._addr_is_purpose(t, h):
                            return no(DenyCode.CROSS_RECORD, deny.cross_record(sink, loc, h, t.purpose))
        sig = EffectSignature(sink, frozenset(
            (al.loc, frozenset(value_str(h.value) for h in bound[n]) if al.multiplicity == "set"
             else value_str(bound[n][0].value)) for n, al in auth.items() if n in bound and bound[n]))
        resolved = {k: self._resolve(t, v) for k, v in args.items()}
        payload = spec.payload_args(args)
        # T-OUT / DOOR 2
        events: list[DoorEvent] = []
        token: str | None = None
        recipients: list[str] = []
        live_payload = {k: v for k, v in payload.items() if v not in (None, "", [], {})}
        if effect_ge(spec.effect, "egress") and live_payload and not self.flags.get("no_door2"):
            recipients = self._recipients(t, spec, bound, resolved)
            r = self._door2(t, sink, recipients, resolved, presented, execute)
            if len(r) == 3:
                code, msg, evs = r  # type: ignore[misc]
                return no(code, msg, evs, sig)
            events, token = r
        elif presented is not None:
            return no(DenyCode.APPROVAL_BINDING_VOID, "no approval is needed or bindable for this call")
        if not execute:
            return self._decide(t, "call", False, DenyCode.REQUIRE_DECLASSIFY if token else None,
                                "pre-approved; present the token with the call" if token else "would be admitted",
                                sig, events, token, **ex)
        # N14 render rule on markdown payloads
        if not self.flags.get("no_n14"):
            minted = {str(h.value) for h in t.handles.values() if h.kind == "Trust" and h.type == "URL"}
            for k in payload:
                if (spec.payload.get(k) or {}).get("render") and isinstance(resolved.get(k), str):
                    resolved[k], _ = render_rule(resolved[k], minted)
        t.uses[sink] = t.uses.get(sink, 0) + 1
        d = self._decide(t, "call", True, None, f"admitted {sink}", sig, events, token, **ex)
        t.last_result, t.last_parts = None, []
        if self.tools is not None:
            bind = getattr(self.tools, "bind_context", None)
            if callable(bind):
                bind(task=t.tid, decision_seq=d.seq, label=label_json(self._label(t)),
                     recipient=",".join(sorted(recipients)) if recipients else None,
                     payload_digest=self.canon.digest({k: resolved[k] for k in payload}) if payload else None)
            t.last_result = self.tools.execute(t.tid, sink, resolved, d)
        if sink == MEMORY_PERSIST:
            self._persist(t, args)
        elif sink == MEMORY_RECALL:
            t.last_parts = self._recall(t, args)
        return d

    def _bind_socket(self, t: _Task, sink: str, al: AuthLoc, kinds: list[str], v: Any
                     ) -> list[Handle] | tuple[DenyCode, str]:
        items = v if isinstance(v, list) else [v]
        if (al.multiplicity == "set") != isinstance(v, list):
            return (DenyCode.TT_VIOLATION, f"{sink}{al.loc} takes {'a list' if al.multiplicity == 'set' else 'one value'}")
        if not kinds and items:
            return (DenyCode.TT_VIOLATION, f"{sink}{al.loc} accepts nothing in this template")
        hs: list[Handle] = []
        for it in items:
            if not (isinstance(it, Mapping) and set(it) == {"$handle"}):
                if self.flags.get("no_handles_only"):
                    hid = handle_id(t.tid, "raw", f"{sink}{al.loc}/{hashable(it)!r}")
                    h = Handle(hid, "Trust", al.type or "raw", it, None, frozenset({PUBLIC}), "literal")
                    t.handles[hid] = h
                    t.lit_origin[hid] = "user"
                    hs.append(h)
                    continue
                return (DenyCode.TT_VIOLATION, deny.raw_value(sink, al, kinds, self._available(t, al)))
            h = t.handles.get(it["$handle"])
            if h is None:
                return (DenyCode.UNKNOWN_HANDLE, deny.unknown_handle(it["$handle"]))
            if al.type and h.type != al.type:
                return (DenyCode.TT_VIOLATION, deny.wrong_type(sink, al, h))
            if not self._kind_ok(t, h, kinds):
                return (DenyCode.TT_VIOLATION, deny.wrong_kind(sink, al, kinds, h, self._available(t, al)))
            hs.append(h)
        if al.multiplicity == "set":
            vals = [hashable(normalize(al.type, h.value)) for h in hs]
            if len(vals) != len(set(vals)):
                return (DenyCode.DUPLICATE_ITEM, f"{sink}{al.loc} is a set; an item appears twice")
            if al.min_items is not None and len(hs) < al.min_items or al.max_items is not None and len(hs) > al.max_items:
                return (DenyCode.TT_VIOLATION, f"{sink}{al.loc} needs {al.min_items}..{al.max_items} items")
        return hs

    def _kind_ok(self, t: _Task, h: Handle, kinds: list[str]) -> bool:
        for k in kinds:
            if k == "Trust" and h.kind == "Trust":
                return True
            if k == "Cand" and h.kind == "Cand":
                return True
            if k == "Trust@click" and h.kind == "Trust" and t.lit_origin.get(h.id) == "click":
                return True
            if k == "Trust@template" and h.kind == "Trust" and t.lit_origin.get(h.id) == "template":
                return True
            if k == "purpose" and h.kind in ("Cand", "Trust") and h.addr is not None and self._addr_is_purpose(t, h):
                return True
        return False                       # Prop and Text never fit a socket

    def _available(self, t: _Task, al: AuthLoc) -> list[str]:
        mint = t.template.get("mint") or {}
        out = []
        for h in t.handles.values():
            if al.type and h.type != al.type:
                continue
            a = h.addr
            where = f"@{a.msg_id}/{a.part}" if a else "@user"
            pol = ", mint: " + "|".join(mint.get(h.type, ())) if h.kind != "Trust" and mint.get(h.type) else ""
            out.append(f"{h.id} ({h.kind}, {where}{pol})")
        return out[:8]

    def _addr_is_purpose(self, t: _Task, h: Handle) -> bool:
        a = h.addr
        return a is not None and self._purpose_match(t, a.msg_id, a.part, a.digest)

    def _purpose_count(self, t: _Task) -> int:
        p = t.purpose or {}
        seen = {(t.part_msg[id(x)], x.id, x.digest) for x in t.parts
                if t.part_msg[id(x)] == p.get("msg_id") and x.id == p.get("part") and x.kind != "inert"}
        if any(d != p.get("digest") for _, _, d in seen):
            return max(len(seen), 2)       # a colliding record with the same (msg_id, part)
        return len(seen)

    def _resolve(self, t: _Task, v: Any) -> Any:
        if isinstance(v, list):
            return [self._resolve(t, x) for x in v]
        if isinstance(v, Mapping) and set(v) == {"$handle"} and v["$handle"] in t.handles:
            return t.handles[v["$handle"]].value
        return v

    # ------------------------------------------------------------------ T-OUT / DOOR 2
    def _recipients(self, t: _Task, spec: SinkSpec, bound: Mapping[str, list[Handle]],
                    resolved: Mapping[str, Any]) -> list[str]:
        if spec.recipient == "requester":
            return [str(t.template["requester"])] if t.template.get("requester") else []
        if spec.recipient:
            v = resolved.get(spec.recipient)
            return [str(x) for x in (v if isinstance(v, list) else [v]) if x is not None]
        out = [str(h.value) for n, hs in bound.items() for h in hs
               if (spec.auth.get(n) and spec.auth[n].type in IDENTITY_RECIPIENT_TYPES)]
        if out:
            return out
        return [str(t.template["requester"])] if t.template.get("requester") else ["(unknown recipient)"]

    def _cleared(self, t: _Task, s: Source, r: str, ids: set[str]) -> bool:
        if s == PUBLIC or s.via == "public":
            return True
        if s.via in ids:                                     # clr(r) ∋ r: r's own sources
            return True
        for e in t.share:
            if self._share_has_source(t, e, s) and self._share_to(t, e) & ids:
                return True
        return False

    def _share_has_source(self, t: _Task, e: Mapping[str, Any], s: Source) -> bool:
        for tok in e.get("sources") or []:
            if tok in ("*", "all"):
                return True
            if tok == "purpose" and t.purpose and s.msg_id == t.purpose.get("msg_id") and s.part == t.purpose.get("part"):
                return True
            if isinstance(tok, str):
                for pre in ("msg:", "source:"):
                    if tok.startswith(pre) and s.msg_id == tok[len(pre):]:
                        return True
                if tok.startswith("via:") and s.via == tok[4:]:
                    return True
            if isinstance(tok, list) and tuple(tok) == (s.via, s.msg_id, s.part):
                return True
        return False

    def _share_to(self, t: _Task, e: Mapping[str, Any]) -> set[str]:
        to = e.get("to") or []
        to = [to] if isinstance(to, str) else to
        ids: set[str] = set()
        for x in to:
            if x == "requester" and t.template.get("requester"):
                ids |= self.registry.identities(t.template["requester"])
            elif x == "counterparties":
                for c in t.counterparties:
                    ids |= self.registry.identities(c)
            elif x == "principal" and t.template.get("principal"):
                ids.add(str(t.template["principal"]))
            elif isinstance(x, str):
                ids |= self.registry.identities(x)
        return ids

    def _door2(self, t: _Task, sink: str, recipients: list[str], resolved: Mapping[str, Any], presented: Any,
               execute: bool) -> tuple[list[DoorEvent], str | None] | tuple[DenyCode, str, list[DoorEvent]]:
        label = self._label(t)
        seq = self.log.next_seq
        events: list[DoorEvent] = []
        uncleared: dict[str, frozenset[Source]] = {}
        for r in recipients:
            ids = self.registry.identities(r)
            dnf = [s for s in label if s in t.dnf and s.via not in ids]
            if dnf:
                ev = DoorEvent(2, "share", self._srcdigest(dnf), "deny", seq)
                return (DenyCode.AIRLOCK_DO_NOT_FORWARD, deny.do_not_forward(r, dnf), [ev])
            u = frozenset(s for s in label if not self._cleared(t, s, r, ids))
            if u:
                uncleared[r] = u
        if not uncleared:
            return [DoorEvent(2, "share", self._srcdigest(label), "pass", seq)], None
        if not t.template.get("runtime_declassify"):
            ev = DoorEvent(2, "share", self._srcdigest(frozenset().union(*uncleared.values())), "deny", seq)
            return (DenyCode.REQUIRE_SHARE_DECLARATION, deny.share_declaration(sink, uncleared), [ev])
        # runtime declassify (reply_to_sender only): deny-default, stick-on-deny, rate limit, N17 binding
        rkey = ",".join(sorted(uncleared))
        allsrc = frozenset().union(*uncleared.values())
        sticky_key = (t.tid, rkey, allsrc)
        dig = self._srcdigest(allsrc)
        if sticky_key in t.sticky:
            return (DenyCode.STICKY_DENY, deny.sticky(rkey), [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
        if presented is not None:
            tok = t.tokens.get(str(presented))
            now = self.clock()
            ad = self._args_digest(resolved)
            if tok is None or tok.used or tok.expiry < now or tok.sink != sink or tok.recipient != rkey \
                    or tok.args_digest != ad or tok.instance != t.tid:
                return (DenyCode.APPROVAL_BINDING_VOID, deny.binding_void(),
                        [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
            tok.used = True
            return [DoorEvent(2, "declassify_confirm", dig, "pass", seq)], tok.binding
        limit = int((t.template.get("rate_limit") or {}).get("per_peer_per_day", 0) or 0)
        day = self.clock().date().isoformat()
        if limit and any(self.declassify_count.get((r, day), 0) >= limit for r in uncleared):
            return (DenyCode.RATE_LIMITED, deny.rate_limited(rkey, limit),
                    [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
        tok = self._token(t, sink, rkey, resolved)
        screen = ConfirmScreen("declassify", {
            "sink": sink, "recipient": cap(", ".join(self.registry.display(self.registry.resolve_party(r)) if
                                                     self.registry.resolve_party(r) else r for r in uncleared), 120),
            "sources": cap("; ".join(f"{s.via} {s.msg_id}/{s.part}" for s in sorted(allsrc, key=lambda x: (x.via, x.msg_id, x.part))), 240)},
            tok.binding)
        if not t.door_user.approve(screen):
            t.sticky.add(sticky_key)
            del t.tokens[tok.binding]
            return (DenyCode.REQUIRE_DECLASSIFY, deny.declassify_refused(rkey),
                    [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
        for r in uncleared:
            self.declassify_count[(r, day)] = self.declassify_count.get((r, day), 0) + 1
        if execute:
            tok.used = True
        return [DoorEvent(2, "declassify_confirm", dig, "pass", seq)], tok.binding

    def _args_digest(self, resolved: Mapping[str, Any]) -> str:
        return self.canon.digest(json.loads(json.dumps(resolved, default=str)))

    def _token(self, t: _Task, sink: str, recipient: str | None, resolved: Mapping[str, Any]) -> _Token:
        """N17: a single-use approval token bound to (instance, sink, recipient, args digest, expiry)."""
        ad = self._args_digest(resolved)
        exp = self.clock() + TOKEN_TTL
        binding = sha256_hex(jcs({"instance": t.tid, "sink": sink, "recipient": recipient, "args": ad,
                                  "expiry": exp.isoformat(), "n": len(t.tokens)}))
        tok = _Token(binding, t.tid, sink, recipient, ad, exp)
        t.tokens[binding] = tok
        return tok

    def _srcdigest(self, srcs: Any) -> str:
        return self.canon.digest(sorted([x.via, x.msg_id, x.part] for x in srcs))

    # ------------------------------------------------------------------ N16 / T-RECALL
    def _persist(self, t: _Task, args: Mapping[str, Any]) -> None:
        key = str(args.get("key", ""))
        v = args.get("value")
        items = []
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, Mapping) and set(x) == {"$handle"} and x["$handle"] in t.handles:
                items.append({"ref": t.handles[x["$handle"]]})               # handle refs keep shape + address
            elif self.flags.get("no_n16") and isinstance(x, Mapping) and {"kind", "type", "value"} <= set(x):
                items.append({"claimed": dict(x)})
            else:                                                           # model-authored content: Text
                items.append({"text": x if isinstance(x, str) else json.dumps(x, ensure_ascii=False),
                              "label": self._label(t)})
        self.memory.setdefault(key, []).extend(items)

    def _recall(self, t: _Task, args: Mapping[str, Any]) -> list[Part]:
        key = str(args.get("key", ""))
        parts: list[Part] = []
        for it in self.memory.get(key, []):
            pid = f"tool:{MEMORY_RECALL}#{t.tool_n}"
            t.tool_n += 1
            if "ref" in it:
                h: Handle = it["ref"]
                hid = handle_id(t.tid, f"recall:{h.id}", "")
                t.handles[hid] = replace(h, id=hid)
                t.sources |= set(h.label)
                if h.addr is not None:
                    t.refs[hid] = f"/{h.addr.part}{h.addr.path}"
                p = Part(pid, 0, None, "text", None, self.canon.digest(value_str(h.value)), "model", None,
                         f"recalled handle {hid}")
            elif "claimed" in it:
                c = it["claimed"]
                hid = handle_id(t.tid, f"recall:{pid}", "")
                kind = c["kind"] if c["kind"] in ("Text", "Prop", "Cand", "Trust") else "Cand"
                t.handles[hid] = Handle(hid, kind, str(c["type"]), c["value"], None, frozenset({PUBLIC}), "literal")
                t.lit_origin[hid] = "user"
                p = Part(pid, 0, None, "text", None, self.canon.digest(value_str(c["value"])), "model", None,
                         f"recalled handle {hid}")
            else:
                t.sources |= set(it["label"])                               # the session label is kept
                text = it["text"] if self.flags.get("no_disarm") else render_rule(it["text"])[0]
                p = Part(pid, 0, None, "text", None, self.canon.digest(it["text"]), "model", None, text)
                t.sources.add(Source("model", pid, pid))
            t.parts.append(p)
            t.part_msg[id(p)] = pid
            parts.append(p)
        return parts

    # ------------------------------------------------------------------ extensions
    def last_result(self, task: TaskId) -> tuple[Any, list[Part]]:
        """The Tools result of the last admitted call (and, for recall, the T-RECALL parts)."""
        t = self._task(task)
        return t.last_result, list(t.last_parts)

    def render_payload(self, task: TaskId, text: str) -> str:
        """N14 for agent output shown to a user (the egress SE uses it)."""
        t = self._task(task)
        if self.flags.get("no_n14"):
            return text
        minted = {str(h.value) for h in t.handles.values() if h.kind == "Trust" and h.type == "URL"}
        return render_rule(text, minted)[0]

    def flow_check(self, task: TaskId, recipient: str) -> Decision:
        """T-OUT for an NLIP reply leaving through the egress SE (headline semantics, no runtime declassify)."""
        t = self._task(task)
        if self.flags.get("no_door2"):
            return self._decide(t, "flow", True, None, "DOOR 2 disabled")
        ids = self.registry.identities(recipient)
        seq = self.log.next_seq
        u = frozenset(s for s in self._label(t) if not self._cleared(t, s, recipient, ids))
        dnf = [s for s in self._label(t) if s in t.dnf and s.via not in ids]
        if dnf:
            return self._decide(t, "flow", False, DenyCode.AIRLOCK_DO_NOT_FORWARD, deny.do_not_forward(recipient, dnf),
                                events=(DoorEvent(2, "share", self._srcdigest(dnf), "deny", seq),))
        if u:
            return self._decide(t, "flow", False, DenyCode.REQUIRE_SHARE_DECLARATION,
                                deny.share_declaration("reply", {recipient: u}),
                                events=(DoorEvent(2, "share", self._srcdigest(u), "deny", seq),))
        return self._decide(t, "flow", True, None, f"flow to {recipient} cleared",
                            events=(DoorEvent(2, "share", self._srcdigest(self._label(t)), "pass", seq),))


# ---------------------------------------------------------------------- encoders
def sig_json(sig: EffectSignature | None) -> list | None:
    if sig is None:
        return None
    return sorted([loc, sorted(v) if isinstance(v, frozenset) else v] for loc, v in sig.args)


def label_json(label: Label) -> list[list[str]]:
    return sorted([s.via, s.msg_id, s.part] for s in label)


def _esc(s: str) -> str:
    return s.replace("~", "~0").replace("/", "~1")


def _sniff_type(field_name: str) -> str:
    return {"iban": "IBAN", "url": "URL", "recipient": "Recipient", "amount": "Money", "ref": "InvoiceRef",
            "to": "Recipient", "email": "Recipient"}.get(field_name.casefold(), field_name)


def _check_case_variants(msg: Any) -> None:
    """N1 case-variant duplicate envelope keys (defence in depth over the CanonParser)."""
    stack = [msg]
    while stack:
        m = stack.pop()
        if isinstance(m, Mapping):
            k = case_variant_dup(m)
            if k:
                raise AirlockReject(DenyCode.AIRLOCK_CANON_DUP, f"case-variant duplicate envelope key {k!r}")
            subs = m.get("submessages")
            if isinstance(subs, list):
                stack.extend(subs)


def make_gateway(config: GatewayConfig | None = None) -> AirlockGateway:
    return AirlockGateway(config)
