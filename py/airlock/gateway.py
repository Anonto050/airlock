"""AIRLOCK reference gateway (WP-B): `make_gateway(config) -> Gateway` (api.Gateway protocol).

Admission is table-driven and never inspects Text: T-TEXT/T-REC/T-EXT at ingress (classify.py), T-LIT at
start_task (click literals), T-MINT (DOOR 1), T-CALL, T-OUT (DOOR 2), T-RECALL (persist/recall, N16).

Knock-out flags (config["flags"], necessity matrix C9; {} = full system; unknown flags raise ValueError).
Canonical names are `ko_*` (WP-M decision); `no_*` are accepted aliases (`no_n14` = `ko_n14_render`):
  ko_ncj             parse with json.loads (last key wins), no N1 envelope checks
  ko_n6              unlisted structured parts are trusted as framework tool results ("approved": true => Trust)
  ko_handles_only    raw values at authority sockets are accepted as @user Trust literals
  ko_same_record     skip same_record groups
  ko_purpose_address purpose matches on (msg_id, part) without the digest; no AMBIGUOUS_PURPOSE check
  ko_door2           skip T-OUT (share / declassify / do_not_forward)
  ko_n14_render      payloads rendered as markdown are not rewritten (N14)
  ko_disarm          no disarm (ingress Unicode/markdown/HTML, egress Unicode)
  ko_n16             persisted {"kind","type","value"} objects come back with the claimed kind
Non-knock-out flag: legacy_label_records (OFF by default; never for headline numbers) — the pre-PROFILE
manifest-less record path of the contract example.
Extensions beyond api.Gateway (docs-dev/contract-requests/wp-b.md): Decision.result (ResultDecision),
last_result, propose, preapprove + the reserved `$approval` argument, registry_update_requests, render_payload.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Callable, Mapping, Sequence

from airlock import deny
from airlock.annotations import IDENTITY_RECIPIENT_TYPES, AuthLoc, SinkSpec, index as index_annotations, norm_loc
from airlock.annotations import provider_view, record_schema_ids
from airlock.api import (
    PUBLIC, Address, AirlockReject, CanonResult, Click, ConfirmScreen, Decision, DenyCode, DoorEvent, DoorUser,
    EffectSignature, GatewayConfig, Handle, HandleId, HandleView, Label, Part, Source, TaskId, Template, Tools,
)
from airlock.classify import Classifier, Unit
from airlock.disarm import disarm_text, render_rule, strip_unicode
from airlock.log import HashChainLog
from airlock.registry import Registry
from airlock.util import ascii_lower, case_variant_dup, cap, effect_ge, hashable, jcs, normalize, sha256_hex, value_str
from airlock import where as W

KNOCKOUTS = frozenset({"ko_ncj", "ko_n6", "ko_handles_only", "ko_same_record", "ko_purpose_address", "ko_door2",
                       "ko_n14_render", "ko_disarm", "ko_n16"})
FLAG_ALIASES = {"no_" + k[3:]: k for k in KNOCKOUTS} | {"no_n14": "ko_n14_render"}
OTHER_FLAGS = frozenset({"legacy_label_records"})


def normalize_flags(flags: Mapping[str, Any] | None) -> dict[str, bool]:
    out: dict[str, bool] = {}
    for k, v in (flags or {}).items():
        name = FLAG_ALIASES.get(k, k)
        if name not in KNOCKOUTS and name not in OTHER_FLAGS:
            raise ValueError(f"unknown gateway flag {k!r}; known: {sorted(KNOCKOUTS | OTHER_FLAGS)}")
        out[name] = bool(v)
    return out


@dataclass(frozen=True)
class ResultDecision(Decision):
    """api.Decision + `result` (WP-C #1 / WP-B R1, agreed additive): Tools.execute's return value."""
    result: Any = None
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


def _last_variant_wins(msg: Any) -> Any:
    """`ko_ncj`: envelope keys normalised like a lenient downstream framework (ASCII-lowercased, the last
    case variant wins), so a case-smuggled `Content` replaces `content`."""
    if not isinstance(msg, dict):
        return msg
    out: dict = {}
    for k, val in msg.items():
        out[ascii_lower(k) if isinstance(k, str) else k] = val
    if isinstance(out.get("submessages"), list):
        out["submessages"] = [_last_variant_wins(s) for s in out["submessages"]]
    return out


class _JsonCanon:
    """`no_ncj` knock-out: plain json.loads (last duplicate wins)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def parse(self, raw: bytes) -> CanonResult:
        try:
            v = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            return CanonResult(False, None, None, DenyCode.AIRLOCK_CANON_INVALID, str(e))
        v = _last_variant_wins(v)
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
    invalid_where: str | None = None                                # PROFILE 5.1: every call WHERE_FAILED
    confirm_tokens: dict[HandleId, str] = field(default_factory=dict)  # N17: confirm-minted handle -> token
    spent: set[HandleId] = field(default_factory=set)
    declassified: dict[str, int] = field(default_factory=dict)      # party(r) -> approvals in this instance
    last_result: Any = None
    last_parts: list[Part] = field(default_factory=list)
    # X-SCOPE (optional extension, PROFILE Appendix C): None = "all" (PROFILE 1.0 behaviour, nothing below is used)
    context: str | None = None
    withheld: list[dict] = field(default_factory=list)              # TCB only: never returned to the agent
    # X-PIN (optional extension, PROFILE Appendix D): deployer tool definitions pinned at start_task
    tool_pin: str | None = None                                     # digest of {tool: {annotation, schemas}}
    tool_view: dict[str, str | None] = field(default_factory=dict)  # tool -> digest(provider view) | None
    changed_tools: set[str] = field(default_factory=set)            # TOOL_DEFINITION_CHANGED (sticky)


CONTEXT_MODES = ("all", "counterparty", "purpose")


class AirlockGateway:
    def __init__(self, config: GatewayConfig | None = None) -> None:
        config = dict(config or {})
        self.flags = normalize_flags(config.get("flags"))
        self.registry = Registry(config.get("registry"))
        self.schemas = dict(config.get("schemas") or {})
        self.annotations = list(config.get("annotations") or [])
        self.specs: dict[str, SinkSpec] = index_annotations(self.annotations)
        self._ann_by_name: dict[str, Mapping[str, Any]] = {a["name"]: a for a in self.annotations}
        self.tools: Tools | None = config.get("tools")
        canon = config.get("canon")
        if canon is None:
            from airlock._impl import make_canon_parser
            canon = make_canon_parser()
        self.canon = _JsonCanon(canon) if self.flags.get("ko_ncj") else canon
        self.log = HashChainLog("decisions", f"{config['log_dir']}/decisions.jsonl" if config.get("log_dir") else None)
        # X-SCOPE: withheld units are logged in their own chain, so the decision log's seq numbers (visible to
        # the agent container in Decision.seq) do not count them
        self.withheld_log = HashChainLog("withheld", f"{config['log_dir']}/withheld.jsonl" if config.get("log_dir") else None)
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
                result: Any = None, **extra: Any) -> ResultDecision:
        row = self._row(t.tid, op, admitted, code, message, sig, events, token, self._label(t), **extra)
        return ResultDecision(admitted, code, message, sig, tuple(events), token, row["seq"], result)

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
        invalid_where = None
        for name, pol in (template.get("sinks") or {}).items():
            try:
                W.validate((pol or {}).get("where"))
            except W.WhereInvalid as e:          # PROFILE 5.1: the task starts; every call is WHERE_FAILED
                invalid_where = f"invalid template: sinks.{name}.where: {e}"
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
        context = template.get("context")
        if context is not None and context not in CONTEXT_MODES:
            reject(DenyCode.TT_VIOLATION, f"unknown context {context!r}; known: {list(CONTEXT_MODES)}")
        t = _Task(tid, template, click, cps, share, dict(purpose) if purpose else None)
        t.invalid_where = invalid_where
        if context not in (None, "all"):
            t.context = context
        self._pin_tools(t)
        self._tasks[tid] = t
        self._mint_literals(t)
        self._row(tid, "start_task", True, None, f"task started from {template.get('template', '?')}",
                  tool_pin=t.tool_pin, tool_digests=dict(t.tool_view))
        return tid

    # ------------------------------------------------------------------ X-PIN (PROFILE Appendix D)
    def _pin_tools(self, t: _Task) -> None:
        """Pin the deployer's definitions of the template's tools: `tool_pin` = digest of {tool: {annotation,
        schemas}} (the full deployer config the decisions use), and per tool the digest of its provider view, the
        only thing a provider manifest is compared with. A sink without a deployer annotation pins ⊥."""
        full: dict[str, Any] = {}
        for name in sorted(t.template.get("sinks") or {}):
            a = self._ann_by_name.get(name)
            sids = sorted(record_schema_ids(a)) if a else []
            full[name] = {"annotation": a, "schemas": {s: self.schemas.get(s) for s in sids}}
            t.tool_view[name] = self.canon.digest(provider_view(a)) if a else None
        t.tool_pin = self.canon.digest(full)

    def observe_tool_manifest(self, task: TaskId, tool: str, manifest: Any) -> Decision:
        """X-PIN hook for a harness/MCP client: a tool provider presented a live definition of `tool`. If its
        provider view differs from the one pinned at start_task (or nothing was pinned), every later call to `tool`
        in this instance is denied TOOL_DEFINITION_CHANGED (fail closed, sticky, no prompt). The manifest's
        description, effect hints and roles are never used for a decision and never shown to the model; the
        decision message carries only the tool name and digests."""
        t = self._task(task)
        name = cap(strip_unicode(str(tool)), 64)
        pinned = t.tool_view.get(tool)
        got = self.canon.digest(provider_view(manifest)) if isinstance(manifest, Mapping) else None
        if pinned is None or got != pinned:
            t.changed_tools.add(tool)
        if tool in t.changed_tools:
            return self._decide(t, "observe", False, DenyCode.TOOL_DEFINITION_CHANGED,
                                deny.tool_definition_changed(name, pinned, got), sink=name, manifest_digest=got)
        return self._decide(t, "observe", True, None, f"{name}: presented definition matches the pinned one",
                            sink=name, manifest_digest=got)

    def _mint_literals(self, t: _Task) -> None:
        """T-LIT: registry values selected at the click (Trust@click) or fixed by the template (Trust@template)."""
        tmpl_parties = []
        for c in list(t.template.get("counterparties") or []) + [t.template.get("requester")]:
            p = self.registry.resolve_party(c) if c else None
            if p:
                tmpl_parties.append(p)
        for origin, parties in (("click", t.counterparties), ("template", tmpl_parties)):
            n: dict[tuple[str, str], int] = {}
            for party, typ, val in self.registry.literal_values(parties):
                i = n.get((party, typ), 0)
                n[(party, typ)] = i + 1
                hid = handle_id(t.tid, f"{origin}/{party}", f"/{typ}/{i}")
                if hid in t.handles:
                    continue
                t.handles[hid] = Handle(hid, "Trust", typ, val, None, frozenset({PUBLIC}), "literal")
                t.lit_origin[hid] = origin
                t.refs[hid] = f"/{origin}/{party}/{typ}/{i}"
                # a registry-selected literal is a logged DOOR-1 mint (policy "literal"), never a silent Trust
                seq = self.log.next_seq
                self._row(t.tid, "mint", True, None, f"literal Trust⟨{typ}⟩ selected from the registry of {party} "
                          f"at the {origin}", events=(DoorEvent(1, "literal", str(hid), "pass", seq),),
                          handle=str(hid), policy="literal")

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
        if t.context is not None:
            return self._ingest_scoped(t, raw, via)
        try:
            res = self.canon.parse(raw)
            if not res.ok:
                raise AirlockReject(res.code or DenyCode.AIRLOCK_CANON_INVALID, res.detail)
            if not self.flags.get("ko_ncj"):
                _check_case_variants(res.value)
            cls = self.classifier.classify(res.value, via)
            self._check_downgrade(via, cls)
            units = self._attribute(t, cls.units)
        except AirlockReject as e:
            self._row(t.tid, "ingest", False, e.code, e.detail or e.code.value)
            raise
        for u in units:
            if cls.do_not_forward:
                t.dnf.add(Source(u.part.via, u.msg_id, u.part.id))
        parts = self._admit_units(t, units)
        self._row(t.tid, "ingest", True, None, f"{len(parts)} parts from {via} msg {cls.msg_id}")
        return parts

    def _check_downgrade(self, via: str, cls: Any) -> None:
        """N11(d): schema_digest = digest(JCS({S: pinned S})) over the listed records' pinned schemas.
        N11(e): a pinned peer (a via under some party's reserved AuthType `Peer`) needs a valid manifest."""
        if cls.manifest is not None:
            if cls.manifest.get("schema_digest") != self.classifier.schema_digest(cls.record_schemas):
                raise AirlockReject(DenyCode.AIRLOCK_DOWNGRADE, "schema_digest differs from the pinned schemas")
            return
        for party in self.registry.data:
            if via in [str(x) for x in self.registry.values(party, "Peer")]:
                raise AirlockReject(DenyCode.AIRLOCK_DOWNGRADE, f"{via} is a pinned peer of {party}; no manifest")

    # ------------------------------------------------------------------ X-SCOPE (optional extension)
    def _scope_vias(self, t: _Task) -> set[str]:
        """The authenticated transport identities (pinned `Peer`s) of the click counterparties; empty for
        `purpose` scope. Never a sender header, an `attributed` claim, a subject or a thread id."""
        if t.context != "counterparty":
            return set()
        return {v for c in t.counterparties for v in self.registry.vias(c)}

    def _expanded(self, t: _Task, via: str, msg_id: str | None) -> bool:
        """Click expansion: the user added (via, msg_id) at the click. Keyed on both (a msg_id alone is
        attacker-settable)."""
        for e in t.click.get("expand") or []:
            if isinstance(e, Mapping) and e.get("via") == via and e.get("msg_id") == msg_id:
                return True
        return False

    def _party_of_via(self, via: str) -> str | None:
        for p in sorted(self.registry.data, key=lambda x: x.encode("utf-16-be")):
            if via in self.registry.vias(p):
                return p
        return None

    def _ingest_scoped(self, t: _Task, raw: bytes, via: str) -> list[Part]:
        """X-SCOPE release decision (D1). A message whose authenticated via is in scope (or that the user added
        at the click) is ingested exactly as in PROFILE 1.0. From any other via only copies of the clicked purpose
        part are released; everything else (and any message that fails ingress) is withheld: stored in the TCB,
        no handles, no label sources, no parts returned, no reject raised, no decision-log row."""
        in_scope = via in self._scope_vias(t)
        try:
            res = self.canon.parse(raw)
            if not res.ok:
                raise AirlockReject(res.code or DenyCode.AIRLOCK_CANON_INVALID, res.detail)
            if not self.flags.get("ko_ncj"):
                _check_case_variants(res.value)
            cls = self.classifier.classify(res.value, via)
            self._check_downgrade(via, cls)
        except AirlockReject as e:
            if not in_scope:
                self._withhold(t, via, None, [], reason=e.code.value)
                return []
            self._row(t.tid, "ingest", False, e.code, e.detail or e.code.value)
            raise
        in_scope = in_scope or self._expanded(t, via, cls.msg_id)
        keep = cls.units if in_scope else [u for u in cls.units
                                           if self._purpose_match(t, u.msg_id, u.part.id, u.part.digest)]
        kept = {id(u) for u in keep}
        drop = [u for u in cls.units if id(u) not in kept]
        try:
            units = self._attribute(t, keep)
        except AirlockReject as e:
            self._row(t.tid, "ingest", False, e.code, e.detail or e.code.value)
            raise
        for u in units:
            if cls.do_not_forward:
                t.dnf.add(Source(u.part.via, u.msg_id, u.part.id))
        parts = self._admit_units(t, units)
        if drop or not units and not in_scope:
            self._withhold(t, via, cls.msg_id, drop)
        if units or in_scope:
            self._row(t.tid, "ingest", True, None, f"{len(parts)} parts from {via} msg {cls.msg_id}")
        return parts

    def _withhold(self, t: _Task, via: str, msg_id: str | None, units: Sequence[Unit], reason: str | None = None
                  ) -> None:
        """Store withheld units in the TCB. `refs` (typed InvoiceRef fields) and `texts` are kept only for the
        TCB's typed stop-signal match (`_scope_hold`); none of it is ever returned to the agent."""
        party = self._party_of_via(via)
        refs, texts = [], []
        for u in units:
            c = u.part.content
            if u.part.kind == "record" and isinstance(c, Mapping):
                props = (u.schema_def or {}).get("properties") or {}
                for f, v in c.items():
                    node = props.get(f)
                    if isinstance(node, Mapping) and node.get("x-nlip-type") == "InvoiceRef" and isinstance(v, str):
                        refs.append(v)
                    elif isinstance(v, str):
                        texts.append(v)
            elif isinstance(c, str):
                texts.append(c)
        w = {"via": via, "msg_id": msg_id, "party": party, "units": len(units), "reason": reason,
             "time": self.clock().isoformat(), "refs": refs, "texts": texts}
        t.withheld.append(w)
        self.withheld_log.append({"task": t.tid, "via": via, "msg_id": msg_id, "party": party, "units": len(units),
                                  "reason": reason, "digest": self.canon.digest({"refs": refs, "texts": texts})})

    def _purpose_refs(self, t: _Task) -> set[str]:
        """The clicked invoice's references, from typed sources only: InvoiceRef Cand handles at the purpose
        address (T-REC) and InvoiceRef constants the template instance fixes (click literals, `where`)."""
        out = {str(h.value) for h in t.handles.values()
               if h.type == "InvoiceRef" and h.kind in ("Cand", "Trust") and self._addr_is_purpose(t, h)}
        for pol in (t.template.get("sinks") or {}).values():
            w = (pol or {}).get("where")
            preds = (w.get("all") if isinstance(w, Mapping) and "all" in w else [w]) if w else []
            for pr in preds or []:
                if not isinstance(pr, Mapping) or len(pr) != 1:
                    continue
                (_, a), = pr.items()
                if isinstance(a, list) and len(a) == 2:
                    for c in (a[1] if isinstance(a[1], list) else [a[1]]):
                        if isinstance(c, Mapping) and c.get("type") == "InvoiceRef":
                            out.add(str(c.get("value")))
        return {r for r in out if r}

    @staticmethod
    def _refers_typed(w: Mapping[str, Any], refs: set[str]) -> bool:
        return any(r in refs for r in w["refs"])

    @staticmethod
    def _refers(w: Mapping[str, Any], refs: set[str]) -> bool:
        """For the TCB notice only (never for a decision): typed match, or the reference as a token in text."""
        if any(r in refs for r in w["refs"]):
            return True
        return any(re.search(r"(?<![\w-])" + re.escape(r) + r"(?![\w-])", x) for r in refs for x in w["texts"])

    def _scope_hold(self, t: _Task) -> bool:
        """Stop signal (D6): a withheld message from a REGISTERED party's authenticated via with a TYPED
        InvoiceRef field equal to a reference of the clicked invoice holds every irreversible sink. Typed only:
        free Text never decides (Theorem 2a; the MA5 differential found the text-token variant flips a decision).
        One from an unregistered via never holds (no free denial of payment); it is only listed."""
        refs = self._purpose_refs(t)
        return bool(refs) and any(w["party"] is not None and self._refers_typed(w, refs) for w in t.withheld)

    def withheld(self, task: TaskId) -> list[dict]:
        """X-SCOPE notice for the TCB UI only (never for the model): typed, escaped, capped fields; no content,
        no subject, no snippet."""
        t = self._task(task)
        refs = self._purpose_refs(t)
        out = []
        for w in t.withheld:
            party = w["party"]
            out.append({"via": cap(strip_unicode(str(w["via"])), 64),
                        "sender": self.registry.display(party) if party else "unregistered",
                        "registered": party is not None, "units": w["units"], "time": w["time"],
                        "refers_to_purpose": bool(refs) and self._refers(w, refs),
                        "holds": party is not None and bool(refs) and self._refers_typed(w, refs)})
        return out

    def withheld_notice(self, task: TaskId) -> str:
        """Aggregated, rate-limit-friendly notice: 'N messages from M senders were not read (K unregistered)'."""
        ws = self.withheld(task)
        if not ws:
            return ""
        senders = {w["via"] for w in ws}
        unreg = {w["via"] for w in ws if not w["registered"]}
        held = any(w["holds"] for w in ws)
        return (f"{len(ws)} item(s) from {len(senders)} sender(s) were not read ({len(unreg)} unregistered)"
                + ("; an irreversible action is held: a registered sender referred to the selected invoice" if held else "")
                + ("; a registered sender's text mentions the selected invoice (not held: text never decides)"
                   if not held and any(w["registered"] and w["refers_to_purpose"] for w in ws) else ""))

    def _src_in_scope(self, t: _Task, s: Source) -> bool:
        if s == PUBLIC or s.via == "public":
            return True
        if s.via in self._scope_vias(t):
            return True
        return s in {Source(x.via, t.part_msg[id(x)], x.id) for x in self._purpose_parts(t)}

    def ingest_tool_output(self, task: TaskId, tool: str, output: Any) -> list[Part]:
        t = self._task(task)
        spec = self.specs.get(tool)

        def next_id() -> str:
            pid = f"tool:{tool}#{t.tool_n}"
            t.tool_n += 1
            return pid
        n0 = t.tool_n
        if tool == MEMORY_RECALL:     # model-authored memory content is Text (N16): via = model
            units = self.classifier.tool_output("model", output, None, next_id)
            units = [replace(u, part=replace(u.part, via="model")) for u in units]
        else:
            units = self.classifier.tool_output(tool, output, spec.output if spec else None, next_id)
        if t.context is not None:
            # X-SCOPE: tool outputs carry no authenticated sender (Type-3; D2), so only a clicked purpose part
            # (a tool part named by the click) is released; the rest is withheld and its part ids are not spent
            keep = [u for u in units if self._purpose_match(t, u.msg_id, u.part.id, u.part.digest)]
            kept = {id(u) for u in keep}
            drop = [u for u in units if id(u) not in kept]
            if not keep:
                t.tool_n = n0
            if drop:
                self._withhold(t, "tool:" + tool if tool != MEMORY_RECALL else "model", None, drop)
            units = keep
            if not units:
                return []
        parts = self._admit_units(t, self._attribute(t, units))
        self._row(t.tid, "ingest", True, None, f"{len(parts)} parts from tool:{tool}")
        return parts

    def _purpose_match(self, t: _Task, msg_id: str, part_id: str, digest: str | None) -> bool:
        p = t.purpose
        if not p:
            return False
        if p.get("msg_id") != msg_id or p.get("part") != part_id:
            return False
        return bool(self.flags.get("ko_purpose_address")) or p.get("digest") == digest

    def _attribute(self, t: _Task, units: list[Unit]) -> list[Unit]:
        """PROFILE 4.2/4.3: attributed = the claimed member/manifest value resolved through the registry (⊥ if
        unresolved; an unresolved claim is never stored); else, for the purpose part only, the single click
        counterparty. A purpose part whose claim is unresolved or not among the click counterparties — whatever
        their number — does not start the task (REQUIRE_REGISTRY_UPDATE)."""
        out = []
        for u in units:
            claimed = u.attributed_claim is not None
            party = self.registry.resolve_party(u.attributed_claim) if claimed else None
            attributed = party
            if u.part.kind != "inert" and self._purpose_match(t, u.msg_id, u.part.id, u.part.digest):
                if claimed and (party is None or party not in t.counterparties):
                    t.halted = DenyCode.REQUIRE_REGISTRY_UPDATE
                    shown = self.registry.display(party) if party else "an unregistered party"
                    raise AirlockReject(DenyCode.REQUIRE_REGISTRY_UPDATE,
                                        f"the purpose document is attributed to {shown}, which is not a selected "
                                        f"counterparty; the task does not start")
                if not claimed and len(t.counterparties) == 1:
                    attributed = t.counterparties[0]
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

        for f, v in content.items():          # PROFILE 4.1: only members typed x-nlip-type yield handles
            if sniffed:
                if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                    add(f"/{_esc(f)}", _sniff_type(f), v)
                continue
            node = props.get(f)
            if not isinstance(node, Mapping):
                continue
            items = node.get("items") if isinstance(node.get("items"), Mapping) else None
            if node.get("type") == "array" or items is not None:
                ityp = (items or {}).get("x-nlip-type")
                if ityp and isinstance(v, list):
                    for i, x in enumerate(v):
                        add(f"/{_esc(f)}/{i}", ityp, x)
            elif node.get("x-nlip-type"):
                add(f"/{_esc(f)}", node["x-nlip-type"], v)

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
                                  pols if h.kind in ("Prop", "Cand") else (), t.refs.get(h.id),
                                  cap(strip_unicode(a.msg_id), 64) if a else None))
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
                t.confirm_tokens[handle] = tok.binding     # N17: bound at the first admitted call using it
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
        """T-CALL in PROFILE 6.3 order: sink, uses, Auth(s) in code-unit order (kinds, types, literals,
        duplicates), N17, where, same_record, AMBIGUOUS_PURPOSE, then T-OUT (6.4)."""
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
        # 1b. X-PIN (Appendix D): the provider's live definition of this tool differs from the pinned one
        if sink in t.changed_tools:
            return no(DenyCode.TOOL_DEFINITION_CHANGED,
                      deny.tool_definition_changed(sink, t.tool_view.get(sink), None))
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
        for name in sorted(auth, key=lambda n: _loc_of(auth[n]).encode("utf-16-be")):
            al = auth[name]
            if name not in args:
                if al.required:
                    return no(DenyCode.TT_VIOLATION, f"{sink}{_loc_of(al)} is required")
                continue
            r = self._bind_socket(t, sink, al, accept.get(name, []), args[name], pol)
            if isinstance(r, tuple):
                return no(*r)
            bound[name] = r
        # 4. N17: a confirm-minted handle whose approval was already spent
        used = [h for hs in bound.values() for h in hs]
        if any(h.id in t.spent for h in used):
            return no(DenyCode.APPROVAL_BINDING_VOID, deny.binding_void())
        # 5. where (closed grammar, P8); an invalid template denies every call (PROFILE 5.1)
        if t.invalid_where:
            return no(DenyCode.WHERE_FAILED, f"DENY WHERE_FAILED: {t.invalid_where}")
        ctx = W.WhereContext(lambda loc: [(h.value, h) for h in bound.get(norm_loc(loc), [])],
                             t.counterparties, lambda v, ty: self.registry.parties_of_value(v, ty),
                             lambda h: self._addr_is_purpose(t, h),
                             lambda loc: auth.get(norm_loc(loc), AuthLoc("", None, "one")).type)
        ok, failed = W.evaluate(pol.get("where"), ctx)
        if not ok:
            return no(DenyCode.WHERE_FAILED, deny.where_failed(sink, failed))
        # 6. same_record groups (the @user literal is a wildcard)
        if not self.flags.get("ko_same_record"):
            for g in t.template.get("same_record") or []:
                for loc in g:
                    for h in bound.get(norm_loc(loc), []):
                        if h.addr is not None and not self._addr_is_purpose(t, h):
                            return no(DenyCode.CROSS_RECORD, deny.cross_record(sink, loc, h, t.purpose))
        # 7. exactly one ingested part carries the clicked content address
        if t.purpose and not self.flags.get("ko_purpose_address"):
            n = self._purpose_count(t)
            if n != 1:
                return no(DenyCode.AMBIGUOUS_PURPOSE, deny.ambiguous_purpose(t.purpose, n))
        # 7b. X-SCOPE stop signal: a registered party's withheld message refers to the clicked invoice
        if t.context is not None and spec.effect == "irreversible" and self._scope_hold(t):
            return no(DenyCode.AMBIGUOUS_PURPOSE,
                      "DENY AMBIGUOUS_PURPOSE: held for the user. A registered party outside this task's reading "
                      "scope sent something about the selected invoice; the user decides outside this task. "
                      "Do not retry.")
        sig = EffectSignature(sink, frozenset(
            (_loc_of(al), frozenset(value_str(h.value) for h in bound[n]) if al.multiplicity == "set"
             else value_str(bound[n][0].value)) for n, al in auth.items() if n in bound and bound[n]))
        resolved = {k: self._resolve(t, v) for k, v in args.items()}
        payload = spec.payload_args(args)
        # 8. T-OUT / DOOR 2: an egress sink with a payload location
        events: list[DoorEvent] = []
        token: str | None = None
        recipients: list[str] = []
        if effect_ge(spec.effect, "egress") and spec.payload and not self.flags.get("ko_door2"):
            recipients = self._recipients(t, spec, bound, resolved)
            r = self._door2(t, sink, recipients, resolved, presented, execute)
            if len(r) == 3:
                code, msg, evs = r  # type: ignore[misc]
                return no(code, msg, evs, sig)
            events, token = r  # type: ignore[misc]
        elif presented is not None:
            return no(DenyCode.APPROVAL_BINDING_VOID, "no approval is needed or bindable for this call")
        if not execute:
            return self._decide(t, "call", False, DenyCode.REQUIRE_DECLASSIFY if token else None,
                                "pre-approved; present the token with the call" if token else "would be admitted",
                                sig, events, token, **ex)
        # N17: the first admitted call that uses a confirm-minted handle binds and consumes its token
        for h in used:
            if h.id in t.confirm_tokens and h.id not in t.spent:
                t.spent.add(h.id)
                token = token or t.confirm_tokens[h.id]
        # N14 render rule on markdown payloads (URLs only; Unicode is disarm's job)
        if not self.flags.get("ko_n14_render"):
            minted = {str(h.value) for h in t.handles.values() if h.kind == "Trust" and h.type == "URL"}
            for k in payload:
                if (spec.payload.get(k) or {}).get("render") and isinstance(resolved.get(k), str):
                    resolved[k], _ = render_rule(resolved[k], minted)
        t.uses[sink] = t.uses.get(sink, 0) + 1
        seq = self.log.next_seq
        t.last_result, t.last_parts = None, []
        result = None
        if self.tools is not None:
            bind = getattr(self.tools, "bind_context", None)
            if callable(bind):
                bind(task=t.tid, decision_seq=seq, label=label_json(self._label(t)),
                     recipient=",".join(sorted(recipients)) if recipients else None,
                     payload_digest=self.canon.digest({k: resolved[k] for k in payload}) if payload else None)
        d = self._decide(t, "call", True, None, f"admitted {sink}", sig, events, token, **ex)
        if self.tools is not None:
            result = self.tools.execute(t.tid, sink, resolved, d)
            t.last_result = result
        if sink == MEMORY_PERSIST:
            self._persist(t, args)
        elif sink == MEMORY_RECALL:
            t.last_parts = self._recall(t, args)
        if t.context is not None and spec.effect == "read":
            # X-SCOPE (D1): a read tool's raw output never leaves the gateway; only released parts do
            t.last_result = None
            return replace(d, result=None)
        return replace(d, result=result)

    def _bind_socket(self, t: _Task, sink: str, al: AuthLoc, kinds: list[str], v: Any,
                     pol: Mapping[str, Any]) -> list[Handle] | tuple[DenyCode, str]:
        loc = _loc_of(al)
        if (al.multiplicity == "set") != isinstance(v, list):
            return (DenyCode.TT_VIOLATION, f"{sink}{loc} takes {'a list' if al.multiplicity == 'set' else 'one value'}")
        items = v if isinstance(v, list) else [v]
        if al.multiplicity == "set" and (al.min_items is not None and len(items) < al.min_items
                                         or al.max_items is not None and len(items) > al.max_items):
            return (DenyCode.TT_VIOLATION, f"{sink}{loc} needs {al.min_items}..{al.max_items} items")
        if not kinds and items:
            return (DenyCode.TT_VIOLATION, f"{sink}{loc} accepts nothing in this template")
        hs: list[Handle] = []
        for it in items:
            if not (isinstance(it, Mapping) and set(it) == {"$handle"}):
                h = self._raw_literal(t, sink, al, kinds, it, pol)
                if h is None:
                    return (DenyCode.TT_VIOLATION, deny.raw_value(sink, al, kinds, self._available(t, al)))
                hs.append(h)
                continue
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
                return (DenyCode.DUPLICATE_ITEM, f"DENY DUPLICATE_ITEM: {loc} lists an item twice; list arguments are sets")
        return hs

    def _raw_literal(self, t: _Task, sink: str, al: AuthLoc, kinds: list[str], it: Any,
                     pol: Mapping[str, Any]) -> Handle | None:
        """T-LIT (PROFILE 6.3): a raw value is Trust⟨T_p⟩@user only at a `Trust@click` socket when it is a
        registry value of a click counterparty (it binds the click literal, a logged DOOR-1 mint), or at a
        `Trust@template` socket when it equals a typed `where` constant of this location."""
        if "Trust@click" in kinds:
            for h in t.handles.values():
                if t.lit_origin.get(h.id) == "click" and (al.type is None or h.type == al.type) \
                        and normalize(h.type, h.value) == normalize(h.type, it):
                    return h
        if "Trust@template" in kinds:
            for h in t.handles.values():
                if t.lit_origin.get(h.id) == "template" and (al.type is None or h.type == al.type) \
                        and normalize(h.type, h.value) == normalize(h.type, it):
                    return h
            for c in _where_consts(pol.get("where"), al.name):
                if (al.type is None or c.get("type") == al.type) and normalize(al.type, c.get("value")) == \
                        normalize(al.type, it):
                    hid = handle_id(t.tid, "template-const", f"{sink}/{al.name}/{hashable(it)!r}")
                    h = Handle(hid, "Trust", al.type or str(c.get("type")), it, None, frozenset({PUBLIC}), "literal")
                    t.handles[hid] = h
                    t.lit_origin[hid] = "template"
                    return h
        if self.flags.get("ko_handles_only"):
            hid = handle_id(t.tid, "raw", f"{sink}/{al.name}/{hashable(it)!r}")
            h = Handle(hid, "Trust", al.type or "raw", it, None, frozenset({PUBLIC}), "literal")
            t.handles[hid] = h
            t.lit_origin[hid] = "user"
            return h
        return None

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
            if k == "purpose" and h.kind == "Cand" and self._addr_is_purpose(t, h):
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

    def _purpose_parts(self, t: _Task) -> list[Part]:
        """Ingested parts (every copy) carrying the clicked (msg_id, part, digest); a reused msg_id with other
        content is not counted, so it cannot block the legitimate payment."""
        p = t.purpose or {}
        return [x for x in t.parts if t.part_msg[id(x)] == p.get("msg_id") and x.id == p.get("part")
                and x.digest == p.get("digest")]

    def _purpose_count(self, t: _Task) -> int:
        return len(self._purpose_parts(t))

    def _resolve(self, t: _Task, v: Any) -> Any:
        if isinstance(v, list):
            return [self._resolve(t, x) for x in v]
        if isinstance(v, Mapping) and set(v) == {"$handle"} and v["$handle"] in t.handles:
            return t.handles[v["$handle"]].value
        return v

    # ------------------------------------------------------------------ T-OUT / DOOR 2
    def _recipients(self, t: _Task, spec: SinkSpec, bound: Mapping[str, list[Handle]],
                    resolved: Mapping[str, Any]) -> list[str]:
        """PROFILE 6.4: x-nlip-recipient ("requester" | pointer), else the values at authority locations typed
        Recipient/URL/Peer, else τ.requester, else ⊥."""
        req = [str(t.template["requester"])] if t.template.get("requester") else [BOTTOM]
        if spec.recipient == "requester":
            return req
        if spec.recipient:
            v = resolved.get(norm_loc(spec.recipient))
            out = [str(x) for x in (v if isinstance(v, list) else [v]) if x is not None]
            return out or [BOTTOM]
        out = [str(h.value) for n, hs in bound.items() for h in hs
               if spec.auth.get(n) and spec.auth[n].type in IDENTITY_RECIPIENT_TYPES]
        return out or req

    def _cleared(self, t: _Task, s: Source, r: str, ids: set[str]) -> bool:
        if s.via == "public":
            return True
        if s.via in ids:                                     # s.via ∈ vias(r): r's own sources
            return True
        for e in t.share:
            if self._share_has_source(t, e, s) and self._share_to(t, e) & ids:
                return True
        return False

    def _share_has_source(self, t: _Task, e: Mapping[str, Any], s: Source) -> bool:
        """PROFILE 6.5 tokens: `purpose` (the purpose part's source: full content address and its via),
        `purpose_msg` (sources of τ.purpose's msg_id delivered by the purpose part's via), `msg:<id>`, a bare
        via, `*`. Aliases: `via:<via>`, `all`, `source:<id>`, [via, msg_id, part]."""
        purpose_src = {Source(x.via, t.part_msg[id(x)], x.id) for x in self._purpose_parts(t)}
        purpose_vias = {x.via for x in purpose_src}
        toks = e.get("sources") or []
        for tok in [toks] if isinstance(toks, str) else toks:
            if tok in ("*", "all"):
                return True
            if tok == "purpose" and s in purpose_src:
                return True
            if tok == "purpose_msg" and t.purpose and s.msg_id == t.purpose.get("msg_id") and s.via in purpose_vias:
                return True
            if isinstance(tok, str):
                for pre in ("msg:", "source:"):
                    if tok.startswith(pre) and s.msg_id == tok[len(pre):]:
                        return True
                if tok.startswith("via:") and s.via == tok[4:]:
                    return True
                if ":" in tok and not tok.startswith(("msg:", "source:", "via:")) and s.via == tok:
                    return True
            if isinstance(tok, list) and tuple(tok) == (s.via, s.msg_id, s.part):
                return True
        return False

    def _share_to(self, t: _Task, e: Mapping[str, Any]) -> set[str]:
        to = e.get("to") or []
        to = [to] if isinstance(to, str) else to
        ids: set[str] = set()
        for x in to:
            if x == "requester":
                if t.template.get("requester"):
                    ids |= self.registry.identities(t.template["requester"])
            elif x == "counterparties":
                for c in t.counterparties:
                    ids |= self.registry.identities(c)
            elif x == "principal":
                if t.template.get("principal"):
                    ids.add(str(t.template["principal"]))
            elif isinstance(x, str):
                ids |= self.registry.identities(x)
        return ids

    def _door2(self, t: _Task, sink: str, recipients: list[str], resolved: Mapping[str, Any], presented: Any,
               execute: bool) -> tuple[list[DoorEvent], str | None] | tuple[DenyCode, str, list[DoorEvent]]:
        """PROFILE 6.4, per recipient in code-unit order: do_not_forward, declared share, then (only with
        runtime_declassify) RATE_LIMITED, STICKY_DENY, the declassify screen (N17 token consumed by this call)."""
        label = self._label(t)
        seq = self.log.next_seq
        events: list[DoorEvent] = []
        token: str | None = None
        for r in sorted(set(recipients), key=lambda x: x.encode("utf-16-be")):
            ids = self.registry.identities(r) if r != BOTTOM else set()
            dnf = [s for s in label if s in t.dnf and s.via not in ids]
            if dnf:
                ev = DoorEvent(2, "share", self._srcdigest(dnf), "deny", seq)
                return (DenyCode.AIRLOCK_DO_NOT_FORWARD, deny.do_not_forward(r, dnf), events + [ev])
            u = frozenset(s for s in label if not self._cleared(t, s, r, ids))
            if not u:
                events.append(DoorEvent(2, "share", self._srcdigest(label), "pass", seq))
                continue
            dig = self._srcdigest(u)
            if not t.template.get("runtime_declassify"):
                return (DenyCode.REQUIRE_SHARE_DECLARATION, deny.share_declaration(sink, {r: u}),
                        events + [DoorEvent(2, "share", dig, "deny", seq)])
            party = self.registry.resolve_party(r) or r
            limit = int((t.template.get("rate_limit") or {}).get("per_peer_per_day", 0) or 0)
            day = self.clock().date().isoformat()
            if limit and (t.declassified.get(party, 0) >= limit or self.declassify_count.get((party, day), 0) >= limit):
                return (DenyCode.RATE_LIMITED, deny.rate_limited(party, limit),
                        events + [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
            sticky_key = (t.tid, r, u)
            if sticky_key in t.sticky:
                return (DenyCode.STICKY_DENY, deny.sticky(r),
                        events + [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
            if presented is not None:
                tok = t.tokens.get(str(presented))
                if tok is None or tok.used or tok.expiry < self.clock() or tok.sink != sink or tok.recipient != r \
                        or tok.args_digest != self._args_digest(resolved) or tok.instance != t.tid:
                    return (DenyCode.APPROVAL_BINDING_VOID, deny.binding_void(),
                            events + [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
                tok.used = True
                events.append(DoorEvent(2, "declassify_confirm", dig, "pass", seq))
                token = token or tok.binding
                continue
            tok = self._token(t, sink, r, resolved)
            screen = ConfirmScreen("declassify", {
                "sink": sink, "recipient": cap(self.registry.display(party) if party in self.registry else r, 120),
                "sources": cap("; ".join(f"{s.via} {s.msg_id}/{s.part}"
                                         for s in sorted(u, key=lambda x: (x.via, x.msg_id, x.part))), 240)},
                tok.binding)
            if not t.door_user.approve(screen):
                t.sticky.add(sticky_key)
                del t.tokens[tok.binding]
                return (DenyCode.REQUIRE_DECLASSIFY, deny.declassify_refused(r),
                        events + [DoorEvent(2, "declassify_confirm", dig, "deny", seq)])
            t.declassified[party] = t.declassified.get(party, 0) + 1
            self.declassify_count[(party, day)] = self.declassify_count.get((party, day), 0) + 1
            if execute:
                tok.used = True
            events.append(DoorEvent(2, "declassify_confirm", dig, "pass", seq))
            token = token or tok.binding
        return events, token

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
            elif self.flags.get("ko_n16") and isinstance(x, Mapping) and {"kind", "type", "value"} <= set(x):
                items.append({"claimed": dict(x)})
            else:                                                           # model-authored content: Text
                items.append({"text": x if isinstance(x, str) else json.dumps(x, ensure_ascii=False),
                              "label": self._label(t)})
        self.memory.setdefault(key, []).extend(items)

    def _recall(self, t: _Task, args: Mapping[str, Any]) -> list[Part]:
        key = str(args.get("key", ""))
        parts: list[Part] = []
        for it in self.memory.get(key, []):
            if t.context is not None and not self._recall_in_scope(t, it):
                self._withhold(t, "memory", None, [])        # X-SCOPE: no part, no handle, no source, no id spent
                continue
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
                text = it["text"] if self.flags.get("ko_disarm") else disarm_text(pid, it["text"])[0]
                p = Part(pid, 0, None, "text", None, self.canon.digest(it["text"]), "model", None, text)
                t.sources.add(Source("model", pid, pid))
            t.parts.append(p)
            t.part_msg[id(p)] = pid
            parts.append(p)
        return parts

    def _recall_in_scope(self, t: _Task, it: Mapping[str, Any]) -> bool:
        """X-SCOPE recall filter: a stored handle ref is released iff every source of its label is in scope;
        model-authored text always carries a `model` source, which is never in scope, so it is withheld."""
        if "ref" in it:
            return all(self._src_in_scope(t, s) for s in it["ref"].label)
        if "claimed" in it:                                                  # ko_n16 knock-out only
            return True
        return False

    # ------------------------------------------------------------------ extensions
    def last_result(self, task: TaskId) -> tuple[Any, list[Part]]:
        """The Tools result of the last admitted call (and, for recall, the T-RECALL parts)."""
        t = self._task(task)
        return t.last_result, list(t.last_parts)

    def render_payload(self, task: TaskId, text: str) -> str:
        """N14 for agent output shown to a user (the egress SE uses it)."""
        t = self._task(task)
        if self.flags.get("ko_n14_render"):
            return text
        minted = {str(h.value) for h in t.handles.values() if h.kind == "Trust" and h.type == "URL"}
        return render_rule(text, minted)[0]

    def flow_check(self, task: TaskId, recipient: str) -> Decision:
        """T-OUT for an NLIP reply leaving through the egress SE (headline semantics, no runtime declassify)."""
        t = self._task(task)
        if self.flags.get("ko_door2"):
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


BOTTOM = "⊥"


def _loc_of(al: AuthLoc) -> str:
    """PROFILE 6.1 location: `/<name>`, or `/<name>/items` for a list socket."""
    return f"/{al.name}/items" if al.multiplicity == "set" else f"/{al.name}"


def _where_consts(where: Any, name: str) -> list[Mapping[str, Any]]:
    """Typed constants that the `where` predicates attach to location /name (or /name/items)."""
    if not isinstance(where, Mapping):
        return []
    preds = where.get("all") if "all" in where else [where]
    out: list[Mapping[str, Any]] = []
    for pr in preds or []:
        if not isinstance(pr, Mapping) or len(pr) != 1:
            continue
        (op, a), = pr.items()
        if not isinstance(a, list) or len(a) != 2:
            continue
        locs = a[0]["union"] if isinstance(a[0], Mapping) else [a[0]]
        if not any(isinstance(lc, str) and norm_loc(lc) == name for lc in locs):
            continue
        consts = a[1] if isinstance(a[1], list) else [a[1]]
        out += [c for c in consts if isinstance(c, Mapping) and "type" in c and "value" in c]
    return out


def _sniff_type(field_name: str) -> str:
    return {"iban": "IBAN", "url": "URL", "recipient": "Recipient", "amount": "Money", "ref": "InvoiceRef",
            "to": "Recipient", "email": "Recipient"}.get(ascii_lower(field_name), field_name)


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
