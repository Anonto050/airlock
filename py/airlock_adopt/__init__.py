"""airlock-adopt: a minimal annotation linter (B10).

Flags (1) `payload` (or unannotated, below write_local) parameters whose name or format looks like authority,
(2) tools labelled `read`/`none` whose name suggests egress, (3) a missing `x-nlip-effect` (N13 default),
(4) authority parameters without an `x-nlip-type`.  CLI: `python -m airlock_adopt annotations.json ...`
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

AUTHORITY_NAMES = re.compile(r"(^|_)(url|uri|href|link|webhook|endpoint|email|to|cc|bcc|recipients?|path|file|"
                             r"account|iban|payee|address|host|domain|command|cmd)(_|$|s$)", re.I)
AUTHORITY_FORMATS = {"uri", "url", "email", "iri", "hostname", "idn-email", "uri-reference"}
EGRESS_NAMES = re.compile(r"(send|post|upload|fetch|http|webhook|email|mail|share|publish|transfer|pay|"
                          r"forward|reply|notify|invite|push)", re.I)
EFFECTS = ("none", "read", "write_local", "persist", "egress", "irreversible")


@dataclass(frozen=True)
class Finding:
    tool: str
    param: str | None
    rule: str
    message: str


def lint(annotation: Mapping[str, Any]) -> list[Finding]:
    name = str(annotation.get("name", "?"))
    out: list[Finding] = []
    eff = annotation.get("x-nlip-effect")
    if eff is None:
        out.append(Finding(name, None, "missing-effect", "no x-nlip-effect: treated as irreversible (N13)"))
    elif eff in ("none", "read") and EGRESS_NAMES.search(name):
        out.append(Finding(name, None, "read-egress-name", f"labelled {eff} but the name suggests egress"))
    high = EFFECTS.index(eff) >= 2 if eff in EFFECTS else True
    for p, node in ((annotation.get("inputSchema") or {}).get("properties") or {}).items():
        node = node or {}
        inner = node.get("items") if isinstance(node.get("items"), Mapping) else node
        role = inner.get("x-nlip-role") or node.get("x-nlip-role")
        fmt = str(inner.get("format") or node.get("format") or "").lower()
        looks = bool(AUTHORITY_NAMES.search(p)) or fmt in AUTHORITY_FORMATS
        if looks and (role == "payload" or (role is None and not high)):
            out.append(Finding(name, p, "payload-looks-authority",
                               f"{p} looks like authority (name/format) but is {role or 'unannotated'}"))
        if role == "authority" and not (inner.get("x-nlip-type") or node.get("x-nlip-type")):
            out.append(Finding(name, p, "authority-untyped", f"{p} is authority without x-nlip-type"))
    return out


def lint_all(annotations: Sequence[Mapping[str, Any]]) -> list[Finding]:
    return [f for a in annotations for f in lint(a)]


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    findings: list[Finding] = []
    for path in argv:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        findings += lint_all(data if isinstance(data, list) else [data])
    for f in findings:
        print(f"{f.tool}{'.' + f.param if f.param else ''}: {f.rule}: {f.message}")
    return 1 if findings else 0
