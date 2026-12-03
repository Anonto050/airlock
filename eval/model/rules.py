"""Rule variants of the typing box for the bounded model checker (plan C5, §E.6).

Each variant is data: the checker in mc.py interprets it. Only the differences that the expected
counterexamples hinge on are modelled; everything else is shared.

| variant | purpose identity | attributed for ⊥ docs | T-LIT joins same_record | DOOR 2 (T-OUT) | registry mint adds a source | Thm 1 statement |
|---|---|---|---|---|---|---|
| v2   | invoice_no lookup (collides)  | ⊥            | no  | none                         | no  | old: Eff ⊆ A_int ∪ ρ1 |
| v3   | content address               | ⊥            | no  | runtime declassify (confirm) | yes | old |
| v3E  | content address               | ⊥            | yes | runtime declassify (confirm) | no  | E1: ... ∪ Confirmed |
| v3H  | content address               | click vendor | yes | share at click; declassify only in reply_to_sender (deny-default, sticky, rate-limited) | no | E1 |
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rules:
    name: str
    purpose_by: str                 # "content" | "invoice_no"
    click_attributes: bool          # H-E2: ⊥ purpose doc -> attributed := click vendor
    lit_joins: bool                 # E4: @user literals join same_record groups
    tout: str                       # "none" | "declassify" | "share"
    registry_adds_source: bool      # v3 bug fixed by E5 ("minting adds no source")
    confirmed_allowed: bool         # E1 restatement of Thm 1 (Confirmed is a declared residual, ρ3)
    screen: str                     # what a confirm screen shows: "ref" (v2) | "typed" (typed value + address)
    pay_mint: dict = field(default_factory=dict)       # AuthType -> policies, for the payment template
    ablation_mint: dict | None = None                  # v3H only: "+runtime confirm (v3)"


V2 = Rules("v2", "invoice_no", False, False, "none", False, False, "ref",
           pay_mint={"IBAN": ("confirm",)})
V3 = Rules("v3", "content", False, False, "declassify", True, False, "typed",
           pay_mint={"IBAN": ("registry_match", "confirm"), "Money": ("confirm",)})
V3E = Rules("v3E", "content", False, True, "declassify", False, True, "typed",
            pay_mint={"IBAN": ("registry_match", "confirm"), "Money": ("confirm",)})
V3H = Rules("v3H", "content", True, True, "share", False, True, "typed",
            pay_mint={"IBAN": ("registry_match",)},
            ablation_mint={"IBAN": ("registry_match", "confirm"), "Money": ("confirm",)})

RULES = {r.name: r for r in (V2, V3, V3E, V3H)}
