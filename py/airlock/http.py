"""HTTP mirror of the Gateway (spec/contracts/gateway-api.md §2). FastAPI is imported lazily."""
from __future__ import annotations

import dataclasses
from enum import Enum
from typing import Any, Mapping

from airlock.api import AirlockReject, DenyCode, EffectSignature, Source


def encode(o: Any) -> Any:
    """frozenset -> sorted list; Source -> [via, msg_id, part]; EffectSignature -> {sink, args}; DenyCode -> str."""
    if isinstance(o, Source):
        return [o.via, o.msg_id, o.part]
    if isinstance(o, EffectSignature):
        return {"sink": o.sink, "args": sorted([loc, sorted(v) if isinstance(v, frozenset) else v]
                                               for loc, v in o.args)}
    if isinstance(o, Enum):
        return o.value
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        return {f.name: encode(getattr(o, f.name)) for f in dataclasses.fields(o)}
    if isinstance(o, (frozenset, set)):
        return sorted((encode(x) for x in o), key=lambda x: repr(x))
    if isinstance(o, Mapping):
        return {str(k): encode(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [encode(x) for x in o]
    return o


def make_app(gateway: Any, default_template: Mapping[str, Any] | None = None) -> Any:
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import JSONResponse

    app = FastAPI(title="AIRLOCK gateway", version="1.0")

    def task_or_404(task: str) -> str:
        try:
            gateway.context_label(task)
        except KeyError:
            raise HTTPException(status_code=404, detail=f"unknown task {task}")
        return task

    @app.exception_handler(AirlockReject)
    async def _reject(_: Request, e: AirlockReject) -> JSONResponse:
        return JSONResponse(status_code=422, content={"code": e.code.value, "detail": e.detail})

    @app.post("/v1/tasks")
    async def start(body: dict) -> dict:
        return {"task": gateway.start_task(body.get("template") or {}, body.get("click") or {})}

    @app.post("/v1/tasks/{task}/nlip")
    async def nlip(task: str, request: Request) -> Any:
        task_or_404(task)
        raw = await request.body()
        return encode(gateway.ingest_nlip(task, raw, request.headers.get("x-via", "peer:unknown")))

    @app.post("/v1/tasks/{task}/tool-output")
    async def tool_output(task: str, body: dict) -> Any:
        task_or_404(task)
        return encode(gateway.ingest_tool_output(task, body["tool"], body.get("output")))

    @app.get("/v1/tasks/{task}/handles")
    async def handles(task: str) -> Any:
        task_or_404(task)
        return encode(gateway.handles(task))

    @app.post("/v1/tasks/{task}/mint")
    async def mint(task: str, body: dict) -> Any:
        task_or_404(task)
        return encode(gateway.mint(task, body["handle"], body["policy"]))

    @app.post("/v1/tasks/{task}/call")
    async def call(task: str, body: dict) -> Any:
        task_or_404(task)
        d = gateway.call(task, body["sink"], body.get("args") or {})
        out = encode(d)
        if d.admitted and getattr(gateway, "tools", None) is not None and hasattr(gateway, "last_result"):
            out["result"] = encode(gateway.last_result(task)[0])
        return out

    @app.get("/v1/tasks/{task}/label")
    async def label(task: str) -> Any:
        task_or_404(task)
        return encode(sorted(gateway.context_label(task), key=lambda s: (s.via, s.msg_id, s.part)))

    @app.post("/nlip")
    async def post_nlip(request: Request) -> Any:
        """NLIP endpoint: canonicalise + classify into the task named by X-Airlock-Task (or a fresh task of the
        default template) and answer with an NLIP text message describing the parts (ECMA-430 shape)."""
        raw = await request.body()
        task = request.headers.get("x-airlock-task")
        if task:
            task_or_404(task)
        else:
            task = gateway.start_task(dict(default_template or {"template": "inspect", "sinks": {}}), {})
        try:
            parts = gateway.ingest_nlip(task, raw, request.headers.get("x-via", "peer:unknown"))
        except AirlockReject as e:
            return JSONResponse(status_code=422, content={"code": e.code.value, "detail": e.detail})
        summary = ", ".join(f"{p.id}:{p.kind}" for p in parts)
        return {"format": "text", "subformat": "english", "content": f"accepted ({summary})",
                "submessages": [{"format": "token", "subformat": "conversation", "content": task}]}

    return app


__all__ = ["make_app", "encode", "DenyCode"]
