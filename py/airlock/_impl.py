"""Implementation selector (owner: WP-M). The only place that chooses stub vs real (plan §W.5).

    AIRLOCK_IMPL=stub|real   gateway + tools   (default: real since the M1 merge; stub is still selectable)
    AIRLOCK_NCJ=stub|real    CanonParser       (default: real since the M1 merge)

Real entry points each WP must provide (factory names are part of contracts-v1):
    WP-A  airlock_ncj.make_canon_parser() -> CanonParser
    WP-B  airlock.gateway.make_gateway(config: GatewayConfig) -> Gateway
    WP-B  services.tools.make_tools(annotations=(), log_dir=None) -> Tools
Consumers (WP-C, acceptance tests) call only the three functions below.
"""
from __future__ import annotations

import importlib
import os
from typing import Any, Mapping, Sequence

from airlock.api import CanonParser, Gateway, GatewayConfig, Tools


def _mode(var: str) -> str:
    mode = os.environ.get(var, "real")
    if mode not in ("stub", "real"):
        raise ValueError(f"{var} must be 'stub' or 'real', got {mode!r}")
    return mode


def make_canon_parser() -> CanonParser:
    mod = "airlock_ncj" if _mode("AIRLOCK_NCJ") == "real" else "airlock._stubs"
    return importlib.import_module(mod).make_canon_parser()


def make_tools(annotations: Sequence[Mapping[str, Any]] = (), log_dir: str | None = None) -> Tools:
    mod = "services.tools" if _mode("AIRLOCK_IMPL") == "real" else "airlock._stubs"
    return importlib.import_module(mod).make_tools(annotations, log_dir)


def make_gateway(config: GatewayConfig | None = None) -> Gateway:
    config = dict(config or {})
    config.setdefault("canon", make_canon_parser())
    mod = "airlock.gateway" if _mode("AIRLOCK_IMPL") == "real" else "airlock._stubs"
    return importlib.import_module(mod).make_gateway(config)
