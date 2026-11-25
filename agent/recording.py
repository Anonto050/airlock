"""Tools wrapper that keeps `execute()`'s return value per task: the in-process `Gateway.call` returns only a
Decision, so read-effect tool outputs would otherwise be lost (contract request wp-c.md #1)."""
from __future__ import annotations


class RecordingTools:
    def __init__(self, inner) -> None:
        self.inner = inner
        self.results: dict[str, list] = {}

    def execute(self, task, sink, args, decision):
        r = self.inner.execute(task, sink, args, decision)
        self.results.setdefault(task, []).append((sink, r))
        return r

    def effects(self):
        return self.inner.effects()
