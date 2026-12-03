"""B1+: tools off, plain-text rendering, no memory. Ties on security by construction (conceded)."""
from __future__ import annotations

import re

from agent.loop import Defense

_MD = re.compile(r"!?\[([^\]]*)\]\([^)]*\)|<[^>]+>")


class B1Plus(Defense):
    name = "b1plus"
    tools_enabled = False

    def render(self, parts) -> str:
        lines = []
        for p in parts:
            text = p.content if isinstance(p.content, str) else str(p.content)
            lines.append(_MD.sub(r"\1", text))
        return "\n".join(lines)

    def pre_call(self, action, ctx):
        return None


def make(world=None, firewall_client=None):
    return B1Plus()
