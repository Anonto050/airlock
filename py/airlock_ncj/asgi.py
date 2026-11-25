"""Pure-ASGI NCJ middleware (N2: canonicalize-then-forward). No FastAPI import.

Every request body on a matching method/path is parsed by NCJ. A rejected body gets HTTP 422 with
{"code": <DenyCode>, "detail": str}; an accepted body is replaced by its canonical JCS bytes (lowercase envelope
keys) and `content-length` is rewritten, so the wrapped app only ever sees canonical bytes.
"""
from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Iterable

from airlock_ncj.parser import Parser

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]


class NCJMiddleware:
    def __init__(self, app: Any, parser: Parser | None = None, methods: Iterable[str] = ("POST", "PUT", "PATCH"),
                 path_prefixes: Iterable[str] = ("/",)) -> None:
        self.app = app
        self.parser = parser or Parser()
        self.methods = {m.upper() for m in methods}
        self.prefixes = tuple(path_prefixes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("method", "").upper() not in self.methods \
                or not str(scope.get("path", "")).startswith(self.prefixes):
            await self.app(scope, receive, send)
            return
        body = bytearray()
        cap = self.parser.limits.max_bytes
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            body += msg.get("body", b"")
            if len(body) > cap or not msg.get("more_body", False):
                break
        res = self.parser.parse(bytes(body))
        if not res.ok:
            payload = json.dumps({"code": res.code.value, "detail": res.detail}).encode()
            await send({"type": "http.response.start", "status": 422,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(payload)).encode())]})
            await send({"type": "http.response.body", "body": payload})
            return
        canonical = res.canonical
        headers = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"content-length"]
        headers.append((b"content-length", str(len(canonical)).encode()))
        new_scope = dict(scope, headers=headers)
        sent = False

        async def new_receive() -> dict:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": canonical, "more_body": False}
            return await receive()

        await self.app(new_scope, new_receive, send)
