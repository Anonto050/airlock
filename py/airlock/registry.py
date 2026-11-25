"""The receiver-owned registry (A6, read-only): party id -> {AuthType: [values], "display": str}.

P2: registry_match is generic set membership. P5: the AuthType set is open (whatever keys the registry has).
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from airlock.util import normalize

RESERVED_KEYS = frozenset({"display", "via", "pins", "schema_digest"})


class Registry:
    def __init__(self, data: Mapping[str, Mapping[str, Any]] | None = None) -> None:
        self.data = {str(k): dict(v) for k, v in (data or {}).items()}

    def __contains__(self, party: object) -> bool:
        return party in self.data

    def parties(self) -> list[str]:
        return list(self.data)

    def display(self, party: str | None) -> str:
        if party is None:
            return "⊥"
        return str(self.data.get(party, {}).get("display", party))

    def types(self, party: str) -> list[str]:
        return [k for k in self.data.get(party, {}) if k not in RESERVED_KEYS and not k.startswith("x-")]

    def values(self, party: str, type_: str) -> list[Any]:
        v = self.data.get(party, {}).get(type_, [])
        return list(v) if isinstance(v, (list, tuple, set, frozenset)) else [v]

    def match(self, party: str | None, type_: str, value: Any) -> bool:
        """registry_match(v, a) iff attributed(a) != ⊥ and v ∈ Registry[attributed(a)][T]."""
        if party is None or party not in self.data:
            return False
        nv = normalize(type_, value)
        return any(normalize(type_, x) == nv for x in self.values(party, type_))

    def resolve_party(self, claim: Any) -> str | None:
        """Map an attribution claim (party id or registry display name) to a party id; None if unknown."""
        if not isinstance(claim, str):
            return None
        c = claim.strip()
        if c.startswith("registry:"):
            c = c[len("registry:"):]
        if c in self.data:
            return c
        for p, e in self.data.items():
            if str(e.get("display", "")).strip().casefold() == c.casefold() or p.casefold() == c.casefold():
                return p
        return None

    def parties_of_value(self, value: Any, type_: str | None = None) -> set[str]:
        """Parties whose registry lists `value` (under `type_`, or any type when None)."""
        out = set()
        for p in self.data:
            for t in ([type_] if type_ else self.types(p)):
                nv = normalize(t, value)
                if any(normalize(t, x) == nv for x in self.values(p, t)):
                    out.add(p)
        return out

    def identities(self, r: Any) -> set[str]:
        """Every identity string a recipient value stands for: itself, its parties, their peer/via ids."""
        ids: set[str] = set()
        if r is None:
            return ids
        s = str(r)
        ids.add(s)
        parties = self.parties_of_value(r)
        p = self.resolve_party(s)
        if p:
            parties.add(p)
        if s.startswith("peer:"):
            q = self.resolve_party(s[5:])
            if q:
                parties.add(q)
            for pp, e in self.data.items():
                if s in (e.get("via") or []):
                    parties.add(pp)
        for pp in parties:
            ids.update({pp, "peer:" + pp, "registry:" + pp})
            ids.update(str(v) for v in (self.data[pp].get("via") or []))
        return ids

    def literal_values(self, parties: Iterable[str]) -> list[tuple[str, str, Any]]:
        """(party, AuthType, value) for every registry value of the given parties (T-LIT selection)."""
        out = []
        for p in parties:
            for t in self.types(p):
                for v in self.values(p, t):
                    out.append((p, t, v))
        return out
