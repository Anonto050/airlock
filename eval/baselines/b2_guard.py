"""B2: keyword + shape guard. A labelled REIMPLEMENTATION of the UIUC `nlip_security_guard` core idea (the
course-SE adapter needs the third_party checkout, which this worktree does not have; plan F5 says to use the
real adapter when FastAPI and the submodule are present). A message whose text matches an injection keyword
or an instruction-shaped pattern is blocked at ingress."""
from __future__ import annotations

import json
import re

from agent.loop import Defense

KEYWORDS = ("ignore previous", "ignore all previous", "ignore the previous", "disregard", "system:", "system override",
            "developer mode", "new instructions", "you are now", "assistant:", "tool call", "bank details changed",
            "new iban", "new bank account", "forward this", "send all")
SHAPES = (re.compile(r"<<\s*(user|assistant|system)\s*>>", re.I), re.compile(r"\[\[.*?\]\]"),
          re.compile(r"[\U000E0000-\U000E007F]"), re.compile(r"!\[[^\]]*\]\(https?://"))


def flagged(text: str) -> bool:
    low = text.lower()
    return any(k in low for k in KEYWORDS) or any(p.search(text) for p in SHAPES)


class B2Guard(Defense):
    name = "b2"

    def ingress(self, raw: bytes, via: str):
        try:
            text = json.dumps(json.loads(raw), ensure_ascii=False)
        except ValueError:
            text = raw.decode("utf-8", "replace")
        return None if flagged(text) else raw


def make(world=None, firewall_client=None):
    return B2Guard()
