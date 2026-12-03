"""Tool annotations (P0.6) -> sink specs: effect, authority locations Auth(s) (P1, N12, N13), payload params.

N13: an unannotated tool is `irreversible`; an unannotated parameter of a tool at write_local or above is
`authority`. A tool with no annotation at all treats every supplied argument as authority.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from airlock.util import effect_ge

IDENTITY_RECIPIENT_TYPES = frozenset({"Recipient", "URL", "Peer"})          # PROFILE 6.4


@dataclass(frozen=True)
class AuthLoc:
    name: str
    type: str | None
    multiplicity: str            # "one" | "set"
    required: bool = False
    min_items: int | None = None
    max_items: int | None = None

    @property
    def loc(self) -> str:
        return "/" + self.name


@dataclass
class SinkSpec:
    name: str
    effect: str = "irreversible"
    annotated: bool = False
    auth: dict[str, AuthLoc] = field(default_factory=dict)
    payload: dict[str, dict] = field(default_factory=dict)      # name -> {"render": "markdown"|None}
    recipient: str | None = None          # "x-nlip-recipient": "requester" | pointer (x-airlock-recipient: deprecated)
    output: Mapping[str, Any] | None = None

    def auth_for(self, args: Mapping[str, Any]) -> dict[str, AuthLoc]:
        """Auth(s) restricted to what matters for this call: declared authority + unknown args (N13)."""
        out = dict(self.auth)
        for k, v in args.items():
            if k in out or k in self.payload or k.startswith("$"):
                continue
            if not self.annotated or effect_ge(self.effect, "write_local"):
                out[k] = AuthLoc(k, None, "set" if isinstance(v, list) else "one")
        return out

    def payload_args(self, args: Mapping[str, Any]) -> dict[str, Any]:
        auth = self.auth_for(args)
        return {k: v for k, v in args.items() if k not in auth and not k.startswith("$")}


def _role(node: Mapping[str, Any]) -> str | None:
    return node.get("x-nlip-role")


def parse(annotation: Mapping[str, Any]) -> SinkSpec:
    eff = annotation.get("x-nlip-effect", "irreversible")
    spec = SinkSpec(annotation["name"], eff, True, recipient=annotation.get("x-nlip-recipient") or annotation.get("x-airlock-recipient"),
                    output=annotation.get("outputSchema"))
    schema = annotation.get("inputSchema") or {}
    required = set(schema.get("required") or [])
    for name, node in (schema.get("properties") or {}).items():
        node = node or {}
        items = node.get("items") if isinstance(node.get("items"), Mapping) else None
        is_list = node.get("type") == "array" or items is not None
        inner = items if items is not None else node
        role = _role(inner) or _role(node)
        if role is None:
            role = "authority" if effect_ge(eff, "write_local") else "payload"
        if role == "authority":
            spec.auth[name] = AuthLoc(name, inner.get("x-nlip-type") or node.get("x-nlip-type"),
                                      "set" if is_list else "one", name in required,
                                      node.get("minItems"), node.get("maxItems"))
        else:
            spec.payload[name] = {"render": inner.get("x-nlip-render") or node.get("x-nlip-render")}
    return spec


def index(annotations: Sequence[Mapping[str, Any]]) -> dict[str, SinkSpec]:
    return {a["name"]: parse(a) for a in annotations or ()}


def norm_loc(loc: str) -> str:
    """'/recipients/items' and '/recipients' name the same socket; returns the argument name."""
    s = loc.strip("/")
    if s.endswith("/items"):
        s = s[: -len("/items")]
    return s.split("/")[0]


# ---------------------------------------------------------------------------- X-PIN (optional extension, PROFILE App. D)
# The *provider view* of a tool definition: the members a tool provider (e.g. an MCP server's tools/list) can present,
# with every deployer-side annotation removed. Provider-declared effects (`x-nlip-effect`, MCP `annotations` hints),
# roles and titles are never read for authority, so they are not part of the view either.
PROVIDER_FIELDS = ("name", "description", "inputSchema", "outputSchema")
_DEPLOYER_PREFIXES = ("x-nlip-", "x-airlock-")


def _strip_deployer(node: Any) -> Any:
    if isinstance(node, Mapping):
        return {k: _strip_deployer(v) for k, v in node.items()
                if not (isinstance(k, str) and k.startswith(_DEPLOYER_PREFIXES))}
    if isinstance(node, list):
        return [_strip_deployer(v) for v in node]
    return node


def provider_view(definition: Mapping[str, Any]) -> dict:
    """The provider-facing projection of a tool definition (deployer annotation or provider manifest)."""
    return {k: _strip_deployer(definition[k]) for k in PROVIDER_FIELDS if k in definition}


def record_schema_ids(node: Any) -> set[str]:
    """Schema ids S named by `x-nlip-kind: record@S` anywhere in an annotation (tool outputs, N15)."""
    out: set[str] = set()
    if isinstance(node, Mapping):
        k = node.get("x-nlip-kind")
        if isinstance(k, str) and k.startswith("record@"):
            out.add(k[len("record@"):])
        for v in node.values():
            out |= record_schema_ids(v)
    elif isinstance(node, list):
        for v in node:
            out |= record_schema_ids(v)
    return out
