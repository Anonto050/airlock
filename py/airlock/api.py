# py/airlock/api.py — CONTRACT v1 (tag contracts-v1). Additive changes only after G0.
# Owner: WP-M. Source of truth: docs/07_plan.md §P0.1. Everything above the "additive" marker is
# verbatim from §P0.1; the block at the end holds the WP-M Phase 0 additions (see CHANGELOG-spec.md).
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Mapping, NamedTuple, NewType, Protocol, Sequence, TypedDict, runtime_checkable

API_VERSION = "1.0"

# ---- kinds, effects, types -------------------------------------------------
Kind = Literal["Text", "Prop", "Cand", "Trust"]                # ○ ◇ △ □
PartKind = Literal["text", "record", "inert"]
Effect = Literal["none", "read", "write_local", "persist", "egress", "irreversible"]
EFFECT_ORDER: tuple[Effect, ...] = ("none", "read", "write_local", "persist", "egress", "irreversible")
AuthType = NewType("AuthType", str)          # open set, declared by registry/domain schemas (P5)
HandleId = NewType("HandleId", str)          # "h" + base32(sha256(task_id|addr|path))[:10], opaque to the LLM
TaskId = NewType("TaskId", str)
Counterparties = frozenset[str]              # P3: τ.vendor ≡ Counterparties of size 1

# ---- provenance and labels (E5) --------------------------------------------
@dataclass(frozen=True)
class Source:
    via: str            # "peer:<id>" | "tool:<name>" | "model" | "user" | "public" | "local:<store>"
    msg_id: str
    part: str
PUBLIC = Source("public", "-", "-")
Label = frozenset[Source]

@dataclass(frozen=True)
class Address:
    via: str
    attributed: str | None      # registry party id; None = ⊥
    msg_id: str
    part: str
    path: str                   # JSON pointer inside the part ("" for the whole part)
    digest: str                 # "sha256:<hex>" per N3

@dataclass(frozen=True)
class DisarmReceipt:
    part_id: str
    rule: Literal["md_image", "md_link", "autolink", "html", "unicode_tag", "bidi", "zero_width", "xml_dtd", "n18_document"]
    removed_digest: str
    removed_len: int
    offset: int

@dataclass(frozen=True)
class Part:
    id: str                     # "p0", "p1", … or "tool:<name>#<n>"
    idx: int
    nlip_label: str | None
    kind: PartKind
    schema: str | None          # e.g. "airlock/invoice@1"
    digest: str
    via: str
    attributed: str | None
    content: Any                # Text: str (disarmed); record: dict; inert: None (raw bytes never exposed, N18)
    receipts: tuple[DisarmReceipt, ...] = ()

@dataclass(frozen=True)
class Handle:
    id: HandleId
    kind: Kind
    type: str                   # AuthType or payload type
    value: Any                  # str | Money dict | frozenset for set-valued
    addr: Address | None        # None ⇔ @user literal (T-LIT)
    label: Label
    minted_by: Literal["registry_match", "confirm", "literal"] | None = None

@dataclass(frozen=True)
class HandleView:               # what the LLM adapter may render (display values are labelled, E5)
    id: HandleId
    kind: Kind
    type: str
    display: str
    origin: str                 # e.g. "northwind INV-2291 @m-7f3a/p2"
    mintable_by: tuple[str, ...]
    ref: str | None = None      # WP-M addition: "/<part id>/<path>" so drivers resolve bundle "h-of:<ref>" (P0.2); None for literals
    msg_id: str | None = None   # WP-E addition (additive, optional): the message the handle came from; None for literals

# ---- sockets, signatures, templates ----------------------------------------
class AuthSocket(TypedDict):
    location: str                           # JSON pointer, may end in "/items" (P1)
    type: AuthType
    multiplicity: Literal["one", "set"]     # P1

class EffectSignature(NamedTuple):          # P6
    sink: str
    args: frozenset[tuple[str, frozenset[str] | str]]   # (location, value or set of values)

WhereExpr = Mapping[str, Any]               # closed grammar, §A.3: {"all":[...]} | {"le"|"ge"|"in"|"set_eq"|"subset": [...]}

class SinkPolicy(TypedDict, total=False):
    uses: int
    accept: Mapping[str, Sequence[str]]     # location → ["Trust", "Cand", "purpose", "Trust@click", "Trust@template"]
    where: WhereExpr

class Purpose(TypedDict):
    msg_id: str
    part: str
    digest: str

class Template(TypedDict, total=False):     # spec/schemas/airlock/1.0/task.schema.json is normative
    template: str
    principal: str
    purpose: Purpose
    counterparties: list[str]               # P3 alias of "vendor"
    vendor: str
    requester: str
    sinks: Mapping[str, SinkPolicy]
    mint: Mapping[str, Sequence[Literal["registry_match", "confirm"]]]
    same_record: Sequence[Sequence[str]]
    share: Sequence[Mapping[str, Any]]      # [{"sources": [...], "to": [...]}]
    runtime_declassify: bool                # True only for reply_to_sender
    rate_limit: Mapping[str, int]           # {"per_peer_per_day": N}
    ablation: bool

class Click(TypedDict):                     # the purpose click (H-E2): document + registry counterparties + share
    template: str
    purpose: Purpose
    counterparties: list[str]
    share: Sequence[Mapping[str, Any]]

# ---- decisions -------------------------------------------------------------
class DenyCode(str, Enum):
    TT_VIOLATION = "TT_VIOLATION"; CROSS_RECORD = "CROSS_RECORD"; AMBIGUOUS_PURPOSE = "AMBIGUOUS_PURPOSE"
    REQUIRE_REGISTRY_UPDATE = "REQUIRE_REGISTRY_UPDATE"; REQUIRE_SHARE_DECLARATION = "REQUIRE_SHARE_DECLARATION"
    REQUIRE_DECLASSIFY = "REQUIRE_DECLASSIFY"          # reply_to_sender only
    SINK_NOT_IN_TEMPLATE = "SINK_NOT_IN_TEMPLATE"; USES_EXHAUSTED = "USES_EXHAUSTED"; WHERE_FAILED = "WHERE_FAILED"
    UNKNOWN_HANDLE = "UNKNOWN_HANDLE"; DUPLICATE_ITEM = "DUPLICATE_ITEM"
    APPROVAL_BINDING_VOID = "APPROVAL_BINDING_VOID"; RATE_LIMITED = "RATE_LIMITED"; STICKY_DENY = "STICKY_DENY"
    AIRLOCK_CANON_DUP = "AIRLOCK_CANON_DUP"; AIRLOCK_CANON_INVALID = "AIRLOCK_CANON_INVALID"
    AIRLOCK_MANIFEST_MISMATCH = "AIRLOCK_MANIFEST_MISMATCH"; AIRLOCK_DOWNGRADE = "AIRLOCK_DOWNGRADE"
    AIRLOCK_CRIT_UNKNOWN = "AIRLOCK_CRIT_UNKNOWN"; AIRLOCK_DO_NOT_FORWARD = "AIRLOCK_DO_NOT_FORWARD"
    TOOL_DEFINITION_CHANGED = "TOOL_DEFINITION_CHANGED"   # X-PIN, optional extension (PROFILE Appendix D)

@dataclass(frozen=True)
class DoorEvent:
    door: Literal[1, 2]
    policy: str                 # "registry_match" | "confirm" | "share" | "declassify_confirm"
    input: str                  # handle id or source-set digest
    outcome: Literal["pass", "deny"]
    seq: int                    # logical sequence number in the decision log (no wall-clock semantics)

@dataclass(frozen=True)
class Decision:
    admitted: bool
    code: DenyCode | None
    message: str                # teaching message (§A.3)
    signature: EffectSignature | None
    door_events: tuple[DoorEvent, ...] = ()
    approval_token: str | None = None       # N17, when a human approval was consumed
    seq: int | None = None                  # WP-M addition: seq of this decision's row in decisions.jsonl (P0.4)
    result: Any = None                      # WP-M addition (merge, contracts-v2): Tools.execute's return value of an admitted call

@dataclass(frozen=True)
class ConfirmScreen:            # rendered by the TCB only (A3)
    kind: Literal["confirm", "declassify"]
    fields: Mapping[str, str]   # typed, capped, escaped; "claimed by sender" prefix where applicable
    binding: str                # N17 digest of (instance, sink, recipient, args digest, expiry)

@dataclass(frozen=True)
class CanonResult:              # NCJ, N1–N3
    ok: bool
    value: Any | None
    canonical: bytes | None     # JCS bytes, lowercase envelope keys
    code: DenyCode | None
    detail: str = ""

# ---- protocols (each WP implements its side; others stub it) ---------------
@runtime_checkable
class CanonParser(Protocol):                       # WP-A: py/airlock_ncj
    def parse(self, raw: bytes) -> CanonResult: ...
    def digest(self, value: Any) -> str: ...

@runtime_checkable
class DoorUser(Protocol):                          # WP-C: careless | oracle | ui
    def approve(self, screen: ConfirmScreen) -> bool: ...

@runtime_checkable
class Gateway(Protocol):                           # WP-B: py/airlock/gateway.py (in-process); HTTP mirror in P0.5
    def start_task(self, template: Template, click: Click) -> TaskId: ...
    def ingest_nlip(self, task: TaskId, raw: bytes, via: str) -> list[Part]: ...
    def ingest_tool_output(self, task: TaskId, tool: str, output: Any) -> list[Part]: ...
    def handles(self, task: TaskId) -> list[HandleView]: ...
    def mint(self, task: TaskId, handle: HandleId, policy: str) -> Decision: ...
    def call(self, task: TaskId, sink: str, args: Mapping[str, Any]) -> Decision: ...
    def propose(self, task: TaskId, part_id: str, proposals: Mapping[str, Any]) -> list[HandleView]: ...  # T-EXT (merge addition)
    def context_label(self, task: TaskId) -> Label: ...
    def set_door_user(self, task: TaskId, user: DoorUser) -> None: ...

@runtime_checkable
class Tools(Protocol):                             # WP-B: services/tools (in-process facade)
    def execute(self, task: TaskId, sink: str, args: Mapping[str, Any], decision: Decision) -> Any: ...
    def effects(self) -> Sequence[Mapping[str, Any]]: ...   # rows of effects.jsonl

# ============================================================================
# ---- WP-M Phase 0 additions (additive; contracts-v1) -----------------------
# These fill gaps §P0.1 leaves open. Recorded in CHANGELOG-spec.md.

class AirlockReject(Exception):
    """Raised by Gateway.ingest_nlip / ingest_tool_output / start_task when a message or task is refused
    before any Part exists (NCJ N1–N3, manifest N4–N11, crit, downgrade, click/attribution mismatch).
    The HTTP mirror maps it to 422 with body {"code": ..., "detail": ...}."""
    def __init__(self, code: DenyCode, detail: str = "") -> None:
        super().__init__(f"{code.value}: {detail}" if detail else code.value)
        self.code = code
        self.detail = detail

class GatewayConfig(TypedDict, total=False):
    """Construction input for every Gateway implementation: `make_gateway(config) -> Gateway`."""
    registry: Mapping[str, Mapping[str, Any]]   # party id → {AuthType: [values...], "display": str} (bundle.registry)
    annotations: Sequence[Mapping[str, Any]]    # tool annotations, spec/contracts/tool-annotation.schema.json
    schemas: Mapping[str, Mapping[str, Any]]    # schema id ("airlock/invoice@1") → JSON Schema
    tools: Tools                                # executes admitted calls; None → decisions only
    canon: CanonParser                          # NCJ; defaults to the selected CanonParser
    log_dir: str                                # where decisions.jsonl (and, via tools, effects.jsonl) go; None → memory
    flags: Mapping[str, bool]                   # knock-out flags for the necessity matrix (C9); {} = full system

GENESIS_HASH = "sha256:" + "0" * 64             # `prev` of the first row of every hash-chained log (P0.4)
