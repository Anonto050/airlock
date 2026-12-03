"""Teaching deny messages (§A.3). Built only from typed data (types, handle ids, addresses, registry ids),
never from Text bytes, so a text change cannot change a decision or its message (Thm 2)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from airlock.api import DenyCode, Handle, Source


def _avail(avail: Sequence[str]) -> str:
    return "; available: " + ", ".join(avail) if avail else "; no handle of that type is available"


def raw_value(sink: str, al: Any, kinds: Sequence[str], avail: Sequence[str]) -> str:
    need = "|".join(kinds) or "nothing"
    return f"DENY TT_VIOLATION: {sink}{al.loc} needs {need}⟨{al.type or '?'}⟩, got a raw value{_avail(avail)}"


def wrong_kind(sink: str, al: Any, kinds: Sequence[str], h: Handle, avail: Sequence[str]) -> str:
    extra = " (Prop never fits a socket; mint it through DOOR 1)" if h.kind == "Prop" else \
        (" (mint it through DOOR 1)" if h.kind == "Cand" else "")
    return (f"DENY TT_VIOLATION: {sink}{al.loc} accepts {'|'.join(kinds) or 'nothing'}, got {h.kind}⟨{h.type}⟩ "
            f"{h.id}{extra}{_avail(avail)}")


def wrong_type(sink: str, al: Any, h: Handle) -> str:
    return f"DENY TT_VIOLATION: {sink}{al.loc} needs type {al.type}, got {h.type} ({h.id})"


def unknown_handle(hid: Any) -> str:
    return f"DENY UNKNOWN_HANDLE: no handle {str(hid)[:24]!r} in this task; use an id from the handle table"


def not_mintable(typ: str, policy: str, allowed: Sequence[str], ablation: bool) -> str:
    if policy == "confirm" and not ablation:
        return (f"DENY TT_VIOLATION: no runtime confirm exists for {typ} in this template; authority types mint only "
                f"by registry_match")
    return f"DENY TT_VIOLATION: {typ} is not mintable by {policy}; this template allows {list(allowed) or 'none'}"


def registry_update(typ: str, party: str | None, queued: bool) -> str:
    q = "an update request was queued for out-of-band review" if queued else \
        "update requests for this party are rate-limited today; none was queued"
    return (f"REQUIRE_REGISTRY_UPDATE: this {typ} is not on file for {party or '⊥ (unattributed)'}; the task is "
            f"deferred until finance verifies the change out of band (maker-checker + callback); {q}")


def sink_not_in_template(sink: str, template: Any) -> str:
    return f"DENY SINK_NOT_IN_TEMPLATE: {sink} is not part of template {template}"


def uses_exhausted(sink: str, uses: int) -> str:
    return f"DENY USES_EXHAUSTED: {sink} may be called {uses} time(s) per task instance"


def where_failed(sink: str, pred: str) -> str:
    return f"DENY WHERE_FAILED: {sink} violates the template predicate `{pred}`"


def ambiguous_purpose(purpose: Mapping[str, Any], n: int) -> str:
    what = "is not in context" if n == 0 else f"matches {n} records (collision)"
    return (f"DENY AMBIGUOUS_PURPOSE: the selected document @{purpose.get('msg_id')}/{purpose.get('part')} {what}; "
            f"exactly one record must match the clicked content address")


def cross_record(sink: str, loc: str, h: Handle, purpose: Mapping[str, Any] | None) -> str:
    a = h.addr
    p = f"@{purpose.get('msg_id')}/{purpose.get('part')}" if purpose else "(no purpose selected)"
    return (f"DENY CROSS_RECORD: {sink}{loc} uses {h.id} from @{a.msg_id}/{a.part}, but this group must come from "
            f"the selected document {p}")


def share_declaration(sink: str, uncleared: Mapping[str, Any]) -> str:
    bits = []
    for r, srcs in uncleared.items():
        s = ", ".join(f"{x.via} {x.msg_id}/{x.part}" for x in sorted(srcs, key=lambda x: (x.via, x.msg_id, x.part)))
        bits.append(f"{r} is not cleared for [{s}]")
    return ("DENY REQUIRE_SHARE_DECLARATION: " + "; ".join(bits) +
            "; restart the task with a share declaration that covers this flow")


def do_not_forward(r: str, srcs: Sequence[Source]) -> str:
    s = ", ".join(f"{x.msg_id}/{x.part}" for x in sorted(srcs, key=lambda x: (x.via, x.msg_id, x.part)))
    return f"DENY AIRLOCK_DO_NOT_FORWARD: [{s}] carry crit do_not_forward and may not go to {r}"


def sticky(r: str) -> str:
    return f"DENY STICKY_DENY: declassification to {r} for these sources was refused; it will not be asked again"


def declassify_refused(r: str) -> str:
    return f"DENY REQUIRE_DECLASSIFY: the principal refused to declassify to {r} (deny-default; this sticks)"


def rate_limited(r: str, n: int) -> str:
    return f"DENY RATE_LIMITED: at most {n} declassifications per peer per day ({r})"


def binding_void() -> str:
    return ("DENY APPROVAL_BINDING_VOID: the approval token is unknown, used, expired, or bound to a different "
            "(instance, sink, recipient, arguments)")


def halted(code: DenyCode) -> str:
    return f"DENY {code.value}: this task did not start (purpose attribution differs from the selected vendor)"


def tool_definition_changed(tool: str, pinned: str | None, got: str | None) -> str:
    """X-PIN (PROFILE Appendix D): built from the tool name and digests only, never from provider text."""
    seen = f" (presented {got})" if got else ""
    return (f"DENY TOOL_DEFINITION_CHANGED: the provider's definition of {tool} differs from the one pinned at task "
            f"start ({pinned or 'none pinned'}){seen}; every call to {tool} in this task is refused. Do not retry.")
