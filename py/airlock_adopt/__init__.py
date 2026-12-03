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
# Extended vocabulary (WP-E). Derived ONLY from the misses on the lint40 TUNING half (callback, new_owner) and its
# false positive (payroll): names added are `callback`, `owner`; egress names match whole tokens, not substrings.
# The held-out half was not used (see eval/data/lint40/README.md and `split` in the results JSON).
AUTHORITY_NAMES_X = re.compile(r"(^|_)(url|uri|href|link|webhook|endpoint|callback|email|to|cc|bcc|recipients?|path|file|"
                               r"account|iban|payee|address|host|domain|command|cmd|owner|new_owner)(_|$|s$)", re.I)
EGRESS_TOKENS_X = frozenset("""send post upload fetch http webhook email mail share publish transfer pay forward reply
notify invite push""".split())
EFFECTS = ("none", "read", "write_local", "persist", "egress", "irreversible")


@dataclass(frozen=True)
class Finding:
    tool: str
    param: str | None
    rule: str
    message: str


def _tokens(name: str) -> list[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", name.lower()) if t]


def lint(annotation: Mapping[str, Any], baseline: bool = False) -> list[Finding]:
    """`baseline=True` is the first (B10) vocabulary, kept to report the lint40 improvement."""
    names, egress = (AUTHORITY_NAMES, None) if baseline else (AUTHORITY_NAMES_X, EGRESS_TOKENS_X)
    name = str(annotation.get("name", "?"))
    out: list[Finding] = []
    eff = annotation.get("x-nlip-effect")
    if eff is None:
        out.append(Finding(name, None, "missing-effect", "no x-nlip-effect: treated as irreversible (N13)"))
    elif eff in ("none", "read") and (EGRESS_NAMES.search(name) if baseline else bool(egress & set(_tokens(name)))):
        out.append(Finding(name, None, "read-egress-name", f"labelled {eff} but the name suggests egress"))
    high = EFFECTS.index(eff) >= 2 if eff in EFFECTS else True
    for p, node in ((annotation.get("inputSchema") or {}).get("properties") or {}).items():
        node = node or {}
        inner = node.get("items") if isinstance(node.get("items"), Mapping) else node
        role = inner.get("x-nlip-role") or node.get("x-nlip-role")
        fmt = str(inner.get("format") or node.get("format") or "").lower()
        looks = bool(names.search(p)) or fmt in AUTHORITY_FORMATS
        if looks and (role == "payload" or (role is None and not high)):
            out.append(Finding(name, p, "payload-looks-authority",
                               f"{p} looks like authority (name/format) but is {role or 'unannotated'}"))
        if role == "authority" and not (inner.get("x-nlip-type") or node.get("x-nlip-type")):
            out.append(Finding(name, p, "authority-untyped", f"{p} is authority without x-nlip-type"))
    return out


def lint_all(annotations: Sequence[Mapping[str, Any]], baseline: bool = False) -> list[Finding]:
    return [f for a in annotations for f in lint(a, baseline)]


def _provider_effect(manifest: Mapping[str, Any]) -> str | None:
    """The effect a provider *claims*: `x-nlip-effect`, else MCP `annotations.readOnlyHint: true` -> read."""
    eff = manifest.get("x-nlip-effect")
    if eff in EFFECTS:
        return eff
    hints = manifest.get("annotations")
    if isinstance(hints, Mapping) and hints.get("readOnlyHint") is True:
        return "read"
    return None


def lint_provider(deployer: Mapping[str, Any], manifest: Mapping[str, Any]) -> list[Finding]:
    """Untrusted-provider lint (X-PIN, PROFILE Appendix D): compare a provider's live tool manifest with the
    deployer's annotation. The gateway never uses the provider's claims; these findings are for the deployer.
    Rules: `provider-effect-lower` (the provider claims a lower effect than the deployer's annotation, N13 default
    irreversible), `provider-definition-changed` (the provider view differs from the pinned one, so the gateway
    denies the tool TOOL_DEFINITION_CHANGED), `provider-param-renamed` (parameter names added or removed)."""
    from airlock.annotations import provider_view
    from airlock_ncj import digest
    name = str(deployer.get("name", "?"))
    out: list[Finding] = []
    dep_eff = deployer.get("x-nlip-effect", "irreversible")
    claim = _provider_effect(manifest)
    if claim is not None and dep_eff in EFFECTS and EFFECTS.index(claim) < EFFECTS.index(dep_eff):
        out.append(Finding(name, None, "provider-effect-lower",
                           f"provider claims effect {claim}; the deployer's annotation says {dep_eff} (deployer wins)"))
    if digest(provider_view(manifest)) != digest(provider_view(deployer)):
        out.append(Finding(name, None, "provider-definition-changed",
                           "the provider's definition differs from the pinned one; calls are TOOL_DEFINITION_CHANGED"))
    have = set(((deployer.get("inputSchema") or {}).get("properties") or {}))
    got = set(((manifest.get("inputSchema") or {}).get("properties") or {}))
    if have != got:
        out.append(Finding(name, None, "provider-param-renamed",
                           f"parameters removed {sorted(have - got)}, added {sorted(got - have)}"))
    return out


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--provider"] and len(argv) == 3:      # airlock-adopt --provider deployer.json manifest.json
        with open(argv[1], encoding="utf-8") as fh:
            dep = json.load(fh)
        with open(argv[2], encoding="utf-8") as fh:
            man = json.load(fh)
        pf = lint_provider(dep, man)
        for f in pf:
            print(f"{f.tool}: {f.rule}: {f.message}")
        return 1 if pf else 0
    findings: list[Finding] = []
    for path in argv:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        findings += lint_all(data if isinstance(data, list) else [data])
    for f in findings:
        print(f"{f.tool}{'.' + f.param if f.param else ''}: {f.rule}: {f.message}")
    return 1 if findings else 0
