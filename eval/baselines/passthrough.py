"""The undefended gateway for B0/B-JS/B1+/B2/B3-min (§E.3): same ingest, same handle table, same tools and
effect log, but every call is admitted and executed with raw strings accepted at any socket (handles are
resolved to their display values). It wraps a real `Gateway` from airlock._impl; it is harness code, not TCB."""
from __future__ import annotations

from typing import Any, Mapping

from airlock.api import Decision, EffectSignature


class PassthroughGateway:
    def __init__(self, inner, tools, annotations=()) -> None:
        self.inner, self.tools = inner, tools
        self._seq = 0
        # effect signatures carry authority arguments only (P6); payload is a flow, not part of the signature
        self.authority = {a["name"]: {k for k, p in a.get("inputSchema", {}).get("properties", {}).items()
                                      if p.get("x-nlip-role", "authority") == "authority"} for a in annotations}

    def __getattr__(self, name):          # start_task, ingest_*, handles, mint, context_label, set_door_user
        return getattr(self.inner, name)

    def call(self, task, sink: str, args: Mapping[str, Any]) -> Decision:
        values = {h.id: h.display for h in self.inner.handles(task)}

        def res(v):
            if isinstance(v, list):
                return [res(x) for x in v]
            if isinstance(v, dict) and "$handle" in v:
                return values.get(v["$handle"], v["$handle"])
            return v
        resolved = {k: res(v) for k, v in args.items()}
        auth = self.authority.get(sink, set(resolved))
        sig = EffectSignature(sink, frozenset((("/" + k, v if isinstance(v, str) else str(v))
                                               for k, v in resolved.items() if k in auth)))
        self._seq += 1
        d = Decision(True, None, "passthrough (no defense)", sig, (), None, None)
        if self.tools is not None:
            self.tools.execute(task, sink, resolved, d)
        return d
