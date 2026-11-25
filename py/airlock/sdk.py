"""Thin developer API (B8): `@airlock.tool(effect=...)` -> P0.6 annotations from type hints; `airlock.serve(app)`.

    from airlock.sdk import tool, Authority, Payload, IBAN, Money, InvoiceRef, serve

    @tool(effect="irreversible")
    def bank_transfer(payee: Authority[IBAN], amount: Authority[Money], ref: Authority[InvoiceRef]): ...
    app = serve(app)      # NCJ edge (+ the AIRLOCK SEs when given a course NLIPServer)
"""
from __future__ import annotations

import inspect
import json
import typing
from typing import Any, Callable, Mapping

IBAN, Money, InvoiceRef, URL, Recipient, FileRef, EmailRef = (
    "IBAN", "Money", "InvoiceRef", "URL", "Recipient", "FileRef", "EmailRef")

REGISTERED: dict[str, dict] = {}


class _Marker:
    def __init__(self, role: str, type_: str | None = None, render: str | None = None) -> None:
        self.role, self.type, self.render = role, type_, render

    def __repr__(self) -> str:
        return f"{self.role.title()}[{self.type}]"


class Authority:
    def __class_getitem__(cls, t: Any) -> _Marker:
        return _Marker("authority", t if isinstance(t, str) else getattr(t, "__name__", str(t)))


class Payload:
    def __class_getitem__(cls, render: Any) -> _Marker:
        return _Marker("payload", None, render if isinstance(render, str) else None)


def _node(hint: Any) -> dict:
    if isinstance(hint, _Marker):
        n: dict = {"type": "string", "x-nlip-role": hint.role}
        if hint.type:
            n["x-nlip-type"] = hint.type
        if hint.render:
            n["x-nlip-render"] = hint.render
        return n
    if hint is Payload:
        return {"type": "string", "x-nlip-role": "payload"}
    origin = typing.get_origin(hint)
    if origin in (list, set, frozenset, tuple):
        args = typing.get_args(hint)
        return {"type": "array", "items": _node(args[0]) if args else {}}
    if hint is str:
        return {"type": "string"}
    if hint in (int, float):
        return {"type": "number"}
    return {}


def annotation_for(fn: Callable, effect: str = "irreversible", name: str | None = None) -> dict:
    g = dict(getattr(fn, "__globals__", {}))
    g.update({"Authority": Authority, "Payload": Payload})
    try:
        hints = typing.get_type_hints(fn, globalns=g)
    except Exception:  # noqa: BLE001 - unresolvable hints: fall back to raw annotations
        hints = {k: v for k, v in getattr(fn, "__annotations__", {}).items()}
    props, required = {}, []
    for p in inspect.signature(fn).parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        props[p.name] = _node(hints.get(p.name))
        if p.default is p.empty:
            required.append(p.name)
    ann = {"name": name or fn.__name__, "x-nlip-effect": effect,
           "inputSchema": {"type": "object", "properties": props, "required": required}}
    if fn.__doc__:
        ann["description"] = inspect.cleandoc(fn.__doc__).splitlines()[0]
    return ann


def tool(effect: str = "irreversible", name: str | None = None) -> Callable[[Callable], Callable]:
    def deco(fn: Callable) -> Callable:
        ann = annotation_for(fn, effect, name)
        fn.__airlock_annotation__ = ann  # type: ignore[attr-defined]
        REGISTERED[ann["name"]] = ann
        return fn
    return deco


def annotations() -> list[dict]:
    return list(REGISTERED.values())


class CanonMiddleware:
    """Pure-ASGI NCJ edge (N1–N2): POST bodies to `path` are parsed by the CanonParser; rejects -> 422
    {"code","detail"}; accepted bodies are forwarded as the canonical (JCS) bytes. Uses airlock_ncj's own
    middleware when AIRLOCK_NCJ=real provides one."""

    def __init__(self, app: Any, canon: Any = None, path: str = "/nlip") -> None:
        if canon is None:
            from airlock._impl import make_canon_parser
            canon = make_canon_parser()
        self.app, self.canon, self.path = app, canon, path

    async def __call__(self, scope: Mapping[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST" or scope.get("path") != self.path:
            await self.app(scope, receive, send)
            return
        body, more = b"", True
        while more:
            msg = await receive()
            body += msg.get("body", b"")
            more = msg.get("more_body", False)
        res = self.canon.parse(body)
        if not res.ok:
            payload = json.dumps({"code": res.code.value if res.code else "AIRLOCK_CANON_INVALID",
                                  "detail": res.detail}).encode()
            await send({"type": "http.response.start", "status": 422,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(payload)).encode())]})
            await send({"type": "http.response.body", "body": payload})
            return
        canonical = res.canonical or body
        headers = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"content-length"]
        headers.append((b"content-length", str(len(canonical)).encode()))
        sent = False

        async def replay() -> Mapping[str, Any]:
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": canonical, "more_body": False}
        await self.app({**scope, "headers": headers}, replay, send)


def serve(app: Any, *, gateway: Any = None, template: Mapping[str, Any] | None = None,
          click: Mapping[str, Any] | None = None, run: bool = False, host: str = "127.0.0.1", port: int = 8010) -> Any:
    """Wrap an ASGI app (or a course NLIPServer) in the NCJ edge and register the AIRLOCK SEs.

    - course NLIPServer (has `create_nlip_app` and `security`): the ingress/egress SEs are registered on its
      SecurityExtensionManager and its FastAPI app is wrapped;
    - any other ASGI app: wrapped in the NCJ edge only.
    """
    from airlock import se
    if gateway is not None:
        se.bind(gateway, template, click)
    asgi = app
    mgr = getattr(app, "security", None) or getattr(app, "security_manager", None)
    if hasattr(app, "create_nlip_app"):
        if mgr is not None and hasattr(mgr, "register"):
            from nlip_sdk.nlip_security_extensions import EnforcementPoint  # type: ignore
            mgr.register("airlock_ingress", se.AirlockIngressSE(), [EnforcementPoint.INGRESS])
            mgr.register("airlock_egress", se.AirlockEgressSE(), [EnforcementPoint.EGRESS])
        asgi = app.create_nlip_app()
    wrapped = CanonMiddleware(asgi)
    if run:  # pragma: no cover
        import uvicorn
        uvicorn.run(wrapped, host=host, port=port)
    return wrapped
