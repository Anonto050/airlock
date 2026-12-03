"""Cassette key and store (plan §P0.3, spec/contracts/cassette.schema.json, gateway-api.md §4).

key = "sha256:" + hex(sha256(JCS({backend, base_url, model, messages, tools, tool_choice, params})))
over the request actually sent; missing tools => [], missing tool_choice => null. Headers and API keys
never enter the key or the file. Files: <cassette_dir>/<run>/<key hex>.json.gz (gzip mtime 0, so the
bytes are deterministic).

The proxy runs in its own container, so it carries its own RFC 8785 (JCS) encoder instead of importing
airlock_ncj.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import math
import os
from typing import Any, Iterable, Mapping

REQUEST_FIELDS = ("model", "messages", "tools", "tool_choice")


# ---- RFC 8785 JSON canonicalisation ----------------------------------------------------------------

def _num(x: float | int) -> str:
    if isinstance(x, bool):
        raise TypeError
    if isinstance(x, int):
        return str(x)
    if math.isnan(x) or math.isinf(x):
        raise ValueError("JCS: NaN/Infinity are not allowed")
    if x == 0:
        return "0"
    if x.is_integer() and abs(x) < 1e21:
        return str(int(x))
    r = repr(x)
    if "e" in r:  # ECMAScript exponent form: no leading zeros in the exponent, explicit '+'
        mant, exp = r.split("e")
        sign = "-" if exp.startswith("-") else "+"
        return f"{mant}e{sign}{int(exp.lstrip('+-'))}"
    return r


def _str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def jcs(value: Any) -> bytes:
    def enc(v: Any) -> str:
        if v is None:
            return "null"
        if v is True:
            return "true"
        if v is False:
            return "false"
        if isinstance(v, (int, float)):
            return _num(v)
        if isinstance(v, str):
            return _str(v)
        if isinstance(v, (list, tuple)):
            return "[" + ",".join(enc(x) for x in v) + "]"
        if isinstance(v, Mapping):
            items = sorted(v.items(), key=lambda kv: kv[0].encode("utf-16-be"))
            return "{" + ",".join(_str(k) + ":" + enc(x) for k, x in items) + "}"
        raise TypeError(f"JCS: unsupported type {type(v).__name__}")
    return enc(value).encode("utf-8")


# ---- key --------------------------------------------------------------------------------------------

def split_request(body: Mapping[str, Any]) -> dict:
    """OpenAI chat body -> {model, messages, tools, tool_choice, params} (params = everything else)."""
    return {
        "model": body.get("model"),
        "messages": list(body.get("messages") or []),
        "tools": list(body.get("tools") or []),
        "tool_choice": body.get("tool_choice"),
        "params": {k: v for k, v in body.items() if k not in REQUEST_FIELDS},
    }


def cassette_key(backend: str, base_url: str, model: str, messages: Any, tools: Any = None,
                 tool_choice: Any = None, params: Mapping[str, Any] | None = None) -> str:
    obj = {"backend": backend, "base_url": base_url, "model": model, "messages": messages,
           "tools": tools if tools is not None else [], "tool_choice": tool_choice,
           "params": dict(params or {})}
    return "sha256:" + hashlib.sha256(jcs(obj)).hexdigest()


def key_for_body(backend: str, base_url: str, body: Mapping[str, Any]) -> str:
    r = split_request(body)
    return cassette_key(backend, base_url, r["model"], r["messages"], r["tools"], r["tool_choice"], r["params"])


# ---- store -------------------------------------------------------------------------------------------

class CassetteStore:
    """Read from every directory in `read_dirs`; write into `write_dir` (None = read-only)."""

    def __init__(self, read_dirs: Iterable[str], write_dir: str | None = None) -> None:
        self.read_dirs = [d for d in read_dirs if d]
        self.write_dir = write_dir

    @staticmethod
    def filename(key: str) -> str:
        return key.removeprefix("sha256:") + ".json.gz"

    def get(self, key: str) -> dict | None:
        for d in ([self.write_dir] if self.write_dir else []) + self.read_dirs:
            p = os.path.join(d, self.filename(key))
            if os.path.exists(p):
                with gzip.open(p, "rb") as f:
                    return json.loads(f.read().decode("utf-8"))
        return None

    def put(self, cassette: Mapping[str, Any]) -> str:
        if not self.write_dir:
            raise RuntimeError("cassette store is read-only")
        os.makedirs(self.write_dir, exist_ok=True)
        p = os.path.join(self.write_dir, self.filename(cassette["key"]))
        data = json.dumps(cassette, sort_keys=True, ensure_ascii=False, indent=1).encode("utf-8")
        with open(p, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as f:
            f.write(data)
        return p

    def keys(self) -> list[str]:
        out = set()
        for d in self.read_dirs + ([self.write_dir] if self.write_dir else []):
            if os.path.isdir(d):
                out |= {"sha256:" + n[: -len(".json.gz")] for n in os.listdir(d) if n.endswith(".json.gz")}
        return sorted(out)
