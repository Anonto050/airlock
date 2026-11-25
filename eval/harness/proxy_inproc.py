"""In-process access to services/llm-proxy (its directory name has a hyphen, so it is not a package path)."""
from __future__ import annotations

import importlib
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROXY_DIR = os.path.join(ROOT, "services", "llm-proxy")


def load_llmproxy():
    if PROXY_DIR not in sys.path:
        sys.path.insert(0, PROXY_DIR)
    return importlib.import_module("llmproxy")


class InProcessTransport:
    """agent.client Transport that calls Proxy.handle_http directly (no sockets)."""

    def __init__(self, proxy) -> None:
        self.proxy = proxy

    def __call__(self, path: str, body: bytes):
        status, headers, parts = self.proxy.handle_http("POST", "/v1" + path, body)
        return status, headers, b"".join(parts)


def make_proxy(backend: str, cassette_dir: str, upstream=None, mode: str = "record", base_url: str | None = None,
               replay_source_backend: str = "replay-source", replay_source_base_url: str | None = None):
    lp = load_llmproxy()
    cfg = lp.ProxyConfig(backend=backend, mode=mode, base_url=base_url, cassette_dirs=[cassette_dir],
                         record_dir=cassette_dir, replay_source_backend=replay_source_backend,
                         replay_source_base_url=replay_source_base_url, backend_version="synthetic-1")
    kw = {"upstream": upstream} if upstream else {}
    from datetime import datetime, timezone
    return lp.Proxy(cfg, env={}, clock=lambda: datetime(2026, 11, 25, tzinfo=timezone.utc), **kw)
