"""Hash-chained append-only JSONL logs (plan §P0.4): decisions.jsonl, effects.jsonl, sink rows."""
from __future__ import annotations

import json
import os
import threading
from typing import Any, Mapping, Sequence

from airlock.api import GENESIS_HASH
from airlock.util import jcs, sha256_hex


class HashChainLog:
    """row.hash = sha256(JCS(row without "hash")); row.prev = previous row's hash; seq from 0."""

    def __init__(self, stream: str, path: str | None = None) -> None:
        self.stream, self.path = stream, path
        self.rows: list[dict] = []
        self._lock = threading.Lock()
        if path:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    @property
    def next_seq(self) -> int:
        return len(self.rows)

    def append(self, row: Mapping[str, Any]) -> dict:
        with self._lock:
            r = {"seq": len(self.rows), "prev": self.rows[-1]["hash"] if self.rows else GENESIS_HASH,
                 "stream": self.stream, **row}
            r["hash"] = sha256_hex(jcs(r))
            self.rows.append(r)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
            return r

    @staticmethod
    def verify(rows: Sequence[Mapping[str, Any]]) -> bool:
        prev = GENESIS_HASH
        for i, row in enumerate(rows):
            body = {k: v for k, v in row.items() if k != "hash"}
            if row.get("seq") != i or row.get("prev") != prev or row.get("hash") != sha256_hex(jcs(body)):
                return False
            prev = row["hash"]
        return True

    @staticmethod
    def read(path: str) -> list[dict]:
        with open(path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]
