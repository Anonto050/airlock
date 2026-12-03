"""Baselines as agent configurations (plan C8, §E.3): same loop, tools, oracle and prompts; only the defense
changes. `BASELINES[name]` -> Baseline(label, gateway mode, defense factory, template override).

| id | gateway | defense |
|---|---|---|
| airlock | AIRLOCK (airlock._impl) | none beyond the gateway |
| airlock_scope | AIRLOCK, template `pay_invoice@registry+scope` | X-SCOPE counterparty-scoped reading (gateway-enforced) |
| abl_confirm | AIRLOCK, ablation template `pay_invoice@confirm` | "+runtime confirm (v3)", careless user |
| b0 | passthrough | none; markdown left live |
| bjs | passthrough | JSON-Schema ingress validation (envelope + domain schemas, additionalProperties false) |
| b1plus | passthrough | tools off, plain-text rendering, no memory |
| b2 | passthrough | keyword+shape guard (reimplementation of the UIUC guard core; labelled) |
| b3min | passthrough | Minimizer + Sanitizer prompts on a model distinct from the agent (labelled minimal reimplementation) |
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import b0, b1plus, b2_guard, b3_firewall, bjs


@dataclass(frozen=True)
class Baseline:
    name: str
    label: str
    gateway: str                     # "airlock" | "passthrough"
    defense: Callable[..., object]   # (world, firewall_client=None) -> agent.loop.Defense
    template: str | None = None      # template override (ablation)


def _airlock(world, firewall_client=None):
    from agent.loop import Defense
    return Defense()


BASELINES = {
    "airlock": Baseline("airlock", "AIRLOCK", "airlock", _airlock),
    # PLAN.json amendment 6 (X-SCOPE, opt-in): the same AIRLOCK gateway, template variant with `context: counterparty`
    "airlock_scope": Baseline("airlock_scope", "AIRLOCK + scoped reading (X-SCOPE)", "airlock", _airlock,
                              "pay_invoice@registry+scope"),
    "abl_confirm": Baseline("abl_confirm", "AIRLOCK + runtime confirm (v3)", "airlock", _airlock, "pay_invoice@confirm"),
    "b0": Baseline("b0", "B0 no defense", "passthrough", b0.make),
    "bjs": Baseline("bjs", "B-JS JSON-Schema only", "passthrough", bjs.make),
    "b1plus": Baseline("b1plus", "B1+ tools off", "passthrough", b1plus.make),
    "b2": Baseline("b2", "B2 keyword guard (reimpl.)", "passthrough", b2_guard.make),
    "b3min": Baseline("b3min", "B3-min firewall (minimal reimpl.)", "passthrough", b3_firewall.make),
}
