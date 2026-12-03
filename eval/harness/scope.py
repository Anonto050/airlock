"""X-SCOPE (optional extension, PROFILE Appendix C): scoped template variants for the S1 world, in memory only.

The committed S1 world (templates, tasks) is unchanged. `scoped(t)` derives `<name>+scope` from a template: same
sinks, mint, same_record and share, plus `context`. Defaults follow review 17 §2: `counterparty` for
pay_invoice and reply_to_sender, `purpose` for single-document translate and summarize. The ablation template
(pay_invoice@confirm) gets no variant.

`ScopeWorld(retarget=True)` switches every task in place to the scoped variant of its template (same task ids,
so the enumerator and the NI harness run unchanged on it).
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from .world import World

SUFFIX = "+scope"
MODES = {"pay_invoice@registry": "counterparty", "pay_invoice@legacy": "counterparty",
         "reply_to_sender": "counterparty", "translate": "purpose", "summarize": "purpose"}


def scope_name(name: str) -> str:
    return name + SUFFIX


def scoped(t: Mapping[str, Any], mode: str | None = None) -> dict:
    out = json.loads(json.dumps(t))
    base = out["template"]
    out["template"] = scope_name(base)
    out["context"] = mode or MODES.get(base, "counterparty")
    return out


class ScopeWorld(World):
    def __init__(self, retarget: bool = True) -> None:
        super().__init__()
        add_scoped_templates(self)
        if retarget:
            for t in self.tasks.values():
                if scope_name(t["template"]) in self.templates:
                    t["template"] = scope_name(t["template"])
                    t["click"] = dict(t["click"], template=t["template"])


def add_scoped_templates(world: World) -> None:
    for name in list(world.templates):
        if name in MODES:
            world.templates[scope_name(name)] = scoped(world.templates[name])
