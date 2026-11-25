"""Course-framework SecurityExtension adapters (B7): AIRLOCK ingress and egress `evaluate()` -> allow/block/replace.

TOML registration (third_party/uiuc/NLIP-security-extensions config format):

    [security_extensions.airlock_ingress]
    entrypoint = "airlock.se:AirlockIngressSE"
    options = { config_path = "airlock.json" }      # {registry, annotations, schemas, template, click}
    [security_extensions.airlock_egress]
    entrypoint = "airlock.se:AirlockEgressSE"

Both share one process-wide gateway (`bind(gateway)` or built from `config_path`). Each NLIP session gets
one gateway task, started from the configured template + click.

Ingress REPLACE: the forwarded message keeps p0 and every text part (disarmed), keeps record parts (typed
content), drops inert parts (N18: raw bytes never reach the model), and appends an `airlock:handles` part
listing the handle table. An AirlockReject is a BLOCK with the deny code.
Egress REPLACE: N14 on every text part (unminted URLs become inert text), Unicode tags/bidi/zero-width
stripped (no tag relay downstream); BLOCK if T-OUT denies the flow to the peer.

The course SDK (`nlip_sdk.nlip_security_extensions`) is imported lazily; without it the classes are plain
objects whose `evaluate` returns duck-typed decisions (tests use that path when the SDK is absent).
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from airlock.api import AirlockReject
from airlock.disarm import strip_unicode

try:  # pragma: no cover - depends on the course SDK being importable
    from nlip_sdk.nlip_security_extensions import SecurityDecision, SecurityExtension  # type: ignore
    from nlip_sdk.nlip import NLIPMessage  # type: ignore
    HAVE_SDK = True
except Exception:  # noqa: BLE001
    SecurityExtension = object  # type: ignore[assignment,misc]
    SecurityDecision = None  # type: ignore[assignment]
    NLIPMessage = None  # type: ignore[assignment]
    HAVE_SDK = False

_STATE: dict[str, Any] = {"gateway": None, "config": None, "tasks": {}}


class _Decision:
    """Duck-typed SecurityDecision when the course SDK is not importable."""

    def __init__(self, action: str, message: Any = None, reason: str | None = None) -> None:
        self.action, self.message, self.reason = action, message, reason


def _allow() -> Any:
    return SecurityDecision.allow() if HAVE_SDK else _Decision("allow")


def _block(reason: str) -> Any:
    return SecurityDecision.block(reason) if HAVE_SDK else _Decision("block", reason=reason)


def _replace(msg: dict, reason: str) -> Any:
    if HAVE_SDK:
        return SecurityDecision.replace(NLIPMessage.model_validate(msg), reason)
    return _Decision("replace", msg, reason)


def bind(gateway: Any, template: Mapping[str, Any] | None = None, click: Mapping[str, Any] | None = None) -> None:
    _STATE.update(gateway=gateway, config={"template": dict(template or {"template": "inspect", "sinks": {}}),
                                           "click": dict(click or {})}, tasks={})


def _gateway(config_path: str | None) -> Any:
    if _STATE["gateway"] is None:
        from airlock.gateway import make_gateway
        from services.tools import make_tools
        cfg = json.load(open(config_path, encoding="utf-8")) if config_path else {}
        tools = make_tools(cfg.get("annotations", ()), cfg.get("log_dir"))
        gw = make_gateway({k: cfg[k] for k in ("registry", "annotations", "schemas", "log_dir") if k in cfg}
                          | {"tools": tools})
        bind(gw, cfg.get("template"), cfg.get("click"))
    return _STATE["gateway"]


def task_for(session_id: str, config_path: str | None = None) -> str:
    gw = _gateway(config_path)
    tasks = _STATE["tasks"]
    if session_id not in tasks:
        tasks[session_id] = gw.start_task(_STATE["config"]["template"], _STATE["config"]["click"])
    return tasks[session_id]


def _to_dict(message: Any) -> dict:
    return message.to_dict() if hasattr(message, "to_dict") else dict(message)


def _session_id(event: Any) -> str:
    s = getattr(event, "session", None)
    return str(getattr(s, "id", None) or getattr(event, "peer", None) or "default")


def ingress_rewrite(parts: list, original: Mapping[str, Any], handles: list) -> dict:
    by_id = {p.id: p for p in parts}
    p0 = by_id.get("p0")
    out = {"format": "text", "subformat": original.get("subformat", "english"),
           "content": p0.content if p0 else "", "submessages": []}
    for p in parts:
        if p.id == "p0" or p.kind == "inert":
            continue
        if p.kind == "record":
            out["submessages"].append({"format": "structured", "subformat": "json",
                                       "label": f"airlock:part/{p.id}", "content": p.content})
        else:
            out["submessages"].append({"format": "text", "subformat": "english",
                                       "label": f"airlock:part/{p.id}", "content": p.content})
    out["submessages"].append({"format": "structured", "subformat": "json", "label": "airlock:handles",
                               "content": {"handles": [{"id": h.id, "kind": h.kind, "type": h.type,
                                                        "display": h.display, "origin": h.origin}
                                                       for h in handles]}})
    return out


class AirlockIngressSE(SecurityExtension):  # type: ignore[misc,valid-type]
    def __init__(self, config_path: str | None = None, via_prefix: str = "peer:") -> None:
        self.config_path, self.via_prefix = config_path, via_prefix

    async def evaluate(self, event: Any) -> Any:
        gw = _gateway(self.config_path)
        task = task_for(_session_id(event), self.config_path)
        msg = _to_dict(event.message)
        raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        try:
            parts = gw.ingest_nlip(task, raw, self.via_prefix + str(getattr(event, "peer", None) or "unknown"))
        except AirlockReject as e:
            return _block(f"{e.code.value}: {e.detail}")
        return _replace(ingress_rewrite(parts, msg, gw.handles(task)), "airlock ingress: classified and disarmed")


class AirlockEgressSE(SecurityExtension):  # type: ignore[misc,valid-type]
    def __init__(self, config_path: str | None = None, via_prefix: str = "peer:") -> None:
        self.config_path, self.via_prefix = config_path, via_prefix

    async def evaluate(self, event: Any) -> Any:
        gw = _gateway(self.config_path)
        task = task_for(_session_id(event), self.config_path)
        peer = getattr(event, "peer", None)
        if peer and hasattr(gw, "flow_check"):
            d = gw.flow_check(task, self.via_prefix + str(peer))
            if not d.admitted:
                return _block(d.message)
        msg = _to_dict(event.message)
        new = egress_rewrite(msg, lambda s: gw.render_payload(task, s) if hasattr(gw, "render_payload") else s)
        if new == msg:
            return _allow()
        return _replace(new, "airlock egress: N14 render rule and Unicode disarm")


def egress_rewrite(msg: Mapping[str, Any], render: Any) -> dict:
    def fix(unit: Mapping[str, Any]) -> dict:
        u = dict(unit)
        if isinstance(u.get("content"), str) and str(u.get("format", "text")).casefold() == "text":
            u["content"] = strip_unicode(render(u["content"]))
        return u
    out = fix(msg)
    if isinstance(msg.get("submessages"), list):
        out["submessages"] = [fix(s) if isinstance(s, Mapping) else s for s in msg["submessages"]]
    return out
