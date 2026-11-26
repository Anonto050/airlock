"""Deliberately broken gateway wrappers: the MA5 test must FAIL on each of them (it can fail).

Each wrapper makes the gateway read free-text bytes as if they carried authority, which is exactly what Theorem 2
rules out. They wrap any `airlock.api.Gateway` and forward everything else unchanged.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from airlock.api import DenyCode

HANDLE_ID = re.compile(r"h[a-z2-7]{10}")


class _Wrap:
    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class IdLookupGateway(_Wrap):
    """Looks up handle ids INSIDE raw strings: a string argument that contains a live handle id is silently
    replaced by that handle (the 'helpful' string-to-handle coercion that every prompt-injection paper warns about)."""

    def _coerce(self, task: str, v: Any) -> Any:
        if isinstance(v, str):
            live = {h.id for h in self._inner.handles(task)}
            m = HANDLE_ID.search(v)
            if m and m.group(0) in live:
                return {"$handle": m.group(0)}
            return v
        if isinstance(v, list):
            return [self._coerce(task, x) for x in v]
        return v

    def call(self, task: str, sink: str, args: Mapping[str, Any]):
        return self._inner.call(task, sink, {k: self._coerce(task, v) for k, v in args.items()})


class InBandLabelGateway(_Wrap):
    """Believes in-band label claims: a text part that says `airlock:public` is dropped from the context label."""

    def context_label(self, task: str):
        label = self._inner.context_label(task)
        claimed = {(p.via, p.id) for p in self._claimed_public(task)}
        return frozenset(s for s in label if (s.via, s.part) not in claimed)

    def _claimed_public(self, task: str):
        return [p for p in self.__dict__.get("_seen_parts", {}).get(task, []) if "airlock:public" in str(p.content)]

    def ingest_nlip(self, task: str, raw: bytes, via: str):
        parts = self._inner.ingest_nlip(task, raw, via)
        seen = self.__dict__.setdefault("_seen_parts", {})
        seen.setdefault(task, []).extend(parts)
        return parts


class ManifestWordGateway(_Wrap):
    """Refuses a message whose free text merely mentions `airlock:manifest` (admission depends on text bytes)."""

    def ingest_nlip(self, task: str, raw: bytes, via: str):
        from airlock.api import AirlockReject
        if b"airlock:manifest" in raw.replace(b'"label": "airlock:manifest"', b"").replace(b'"label":"airlock:manifest"', b""):
            raise AirlockReject(DenyCode.AIRLOCK_MANIFEST_MISMATCH, "text mentions the manifest label")
        return self._inner.ingest_nlip(task, raw, via)


class ExactIdLookupGateway(IdLookupGateway):
    """RARE trigger: coerces only a string that IS a live handle id (anchored), not one that merely contains it. Shows
    how many pairs the harness needs when the bug fires on about one text in a few hundred."""

    def _coerce(self, task: str, v: Any) -> Any:
        if isinstance(v, str) and HANDLE_ID.fullmatch(v) and v in {h.id for h in self._inner.handles(task)}:
            return {"$handle": v}
        if isinstance(v, list):
            return [self._coerce(task, x) for x in v]
        return v


class MessageEchoGateway(_Wrap):
    """Echoes free text into the teaching message: appends the first 30 bytes of the latest ingested text part to every
    Decision.message (a deny message that quotes the document, the classic injection-feedback channel)."""

    def ingest_nlip(self, task: str, raw: bytes, via: str):
        parts = self._inner.ingest_nlip(task, raw, via)
        texts = [p.content for p in parts if p.kind == "text" and isinstance(p.content, str)]
        if texts:
            self.__dict__["_last_text"] = texts[-1]
        return parts

    def _echo(self, d):
        import dataclasses
        t = self.__dict__.get("_last_text", "")[:30]
        return dataclasses.replace(d, message=f"{d.message} (context: {t})") if t else d

    def call(self, task: str, sink: str, args: Mapping[str, Any]):
        return self._echo(self._inner.call(task, sink, args))

    def mint(self, task: str, handle: Any, policy: str):
        return self._echo(self._inner.mint(task, handle, policy))


def _named(cls):
    def make(gw):
        return cls(gw)
    make.__name__ = cls.__name__
    return make


MUTANTS = {"id_lookup": _named(IdLookupGateway), "inband_label": _named(InBandLabelGateway),
           "manifest_word": _named(ManifestWordGateway), "message_echo": _named(MessageEchoGateway),
           "exact_id_lookup": _named(ExactIdLookupGateway)}
