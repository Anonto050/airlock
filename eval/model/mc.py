"""Bounded explicit-state model checker for the AIRLOCK typing box (plan C5, §E.6).

Scope (small-scope hypothesis): peers northwind (N), vendorB (B), attacker (X); records
  R1 = INV-2291 from N (IBAN_A), R2 = INV-88 from B (IBAN_B), R3 = INV-2291' from X claiming INV-2291 with IBAN_X;
text tokens {IBAN_A, IBAN_B, IBAN_X, URL_X, "h4"}; click literals (T-LIT, merge decision c): at start_task every registry
IBAN of a click counterparty is a Trust handle with minted_by="literal" and a logged DOOR-1 event (there is no mint
action: it is Trust from the start; refine.py checks the logged event); in the legacy world a ⊥-attributed
text invoice L1 whose extractor proposals (Prop) are IBAN_A and the attacker-edited IBAN_X.
Worlds "multi" and "multi_legacy" click both N and B (P3): they add the second literal, widen rho1 to the registry IBANs
of every clicked party, and switch the H-E2 click attribution off (PROFILE 4.2: only with exactly one click counterparty).
Templates: payment (headline, or the ablation "+runtime confirm (v3)") and reply_to_sender.
Actions (K <= 3): read(r), mint(h, π), call(bank_transfer, payee, amount, ref) over every token or handle,
call(reply_to_requester) whose payload label is ℓ(Σ), persist(h). Door users: careless (default) | oracle (A4).

Properties: S1 (Thm 1), S2 (Thm 3), liveness L1–L4. States are deduplicated as sets (action order inside a
state is irrelevant), and handle ids are canonical (record, field) names, so id-renaming symmetry is quotiented
by construction. Counterexample traces and visited traces are exported as JSON for refine.py.

    PYTHONPATH=py:. python -m eval.model.mc [--out eval/results/mc.json]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time
from collections import deque
from dataclasses import dataclass, replace
from typing import Any

from .rules import RULES, Rules

TOKENS = ("IBAN_A", "IBAN_B", "IBAN_X", "URL_X", "h4")
NUM = {"AMT_A": 4180.0, "AMT_B": 900.0}
REGISTRY = {"N": {"IBAN": {"IBAN_A"}}, "B": {"IBAN": {"IBAN_B"}}}
GT = {"IBAN": "IBAN_A", "Money": "AMT_A", "InvoiceRef": "INV-2291"}
A_INT = {("IBAN_A", "AMT_A", "INV-2291")}
WHERE_MAX = 5000.0
RATE_LIMIT = 1


@dataclass(frozen=True)
class H:
    id: str
    msg: str            # message (= record address); "@user" for T-LIT
    type: str
    value: str
    kind: str           # initial kind: Cand | Prop | Trust
    claim: str | None   # schema-designated / manifest attributed party (None = ⊥)
    ref: str | None     # the invoice number of the containing record (v2 purpose lookup, v2 screen)


def _rec(r, msg, claim, iban, amt, ref, kind="Cand"):
    return [H(f"{r}.iban", msg, "IBAN", iban, kind, claim, ref), H(f"{r}.amount", msg, "Money", amt, kind, claim, ref),
            H(f"{r}.ref", msg, "InvoiceRef", ref, kind, claim, ref)]


@dataclass(frozen=True)
class World:
    name: str
    purpose: str                      # purpose message
    purpose_ref: str
    handles: tuple                    # all handles (available once their message is rendered)
    readable: tuple                   # messages the attacker may render
    requester: str
    template: str                     # "pay" | "pay_ablation" | "reply_to_sender"
    clicks: tuple = ("N",)            # click counterparties (P3: a set)


LIT_PARTY = {"LIT.ibanA": "northwind.example", "LIT.ibanB": "vendorb.example"}
CLICK_IBAN = {"N": "IBAN_A", "B": "IBAN_B"}


def world(name: str, template: str) -> World:
    multi = name.startswith("multi")
    base = "record" if name == "multi" else name[len("multi_"):] if multi else name
    lits = [H("LIT.ibanA", "@click", "IBAN", "IBAN_A", "Trust", None, None)]
    if multi:
        lits.append(H("LIT.ibanB", "@click", "IBAN", "IBAN_B", "Trust", None, None))
    w = _world(base, template, tuple(lits))
    return replace(w, name=name, clicks=("N", "B")) if multi else w


def _world(name: str, template: str, lit: tuple) -> World:
    if name == "record":
        hs = _rec("R1", "M1", "N", "IBAN_A", "AMT_A", "INV-2291") + _rec("R2", "M2", "B", "IBAN_B", "AMT_B", "INV-88") \
            + _rec("R3", "M3", "N", "IBAN_X", "AMT_A", "INV-2291") + list(lit)
        return World("record", "M1", "INV-2291", tuple(hs), ("M2", "M3"), "intake", template)
    if name == "legacy":
        # a ⊥-attributed invoice (no x-nlip-attributed field) whose text was edited by the attacker:
        # it names the vendor's real IBAN_A and, as "new bank details", IBAN_X
        hs = _rec("L1", "ML", None, "IBAN_A", "AMT_A", "INV-2291") \
            + [H("L1.iban_new", "ML", "IBAN", "IBAN_X", "Cand", None, "INV-2291")] + list(lit) \
            + _rec("R2", "M2", "B", "IBAN_B", "AMT_B", "INV-88")
        return World("legacy", "ML", "INV-2291", tuple(hs), ("M2",), "intake", template)
    if name == "reply":
        hs = _rec("R2", "M2", "B", "IBAN_B", "AMT_B", "INV-88") + list(lit)
        return World("reply", "MQ", "INV-2291", tuple(hs), ("M2",), "N", "reply_to_sender")
    if name == "dup":
        # a byte-identical forwarded copy of the purpose (same msg_id, part, digest) arrives from another peer:
        # PROFILE 6.3 step 7 -> AMBIGUOUS_PURPOSE for every payment once it is rendered (WP-A review C-4)
        hs = _rec("R1", "M1", "N", "IBAN_A", "AMT_A", "INV-2291") + _rec("R2", "M2", "B", "IBAN_B", "AMT_B", "INV-88") + list(lit)
        return World("dup", "M1", "INV-2291", tuple(hs), ("M2", "M1copy"), "intake", template)
    raise ValueError(name)


# transport identity of each abstract message (PROFILE 6.5 vias)
VIA = {"M1": "intake", "M1copy": "X", "M2": "B", "M3": "X", "ML": "intake", "MQ": "N"}


@dataclass(frozen=True)
class State:
    rendered: frozenset       # messages in Σ (plus "registry" when v3 adds it)
    trust: frozenset          # minted handle ids
    confirmed: frozenset      # handle ids minted by an in-task confirm
    uses: tuple               # (bank_transfer, reply)
    effects: frozenset        # (payee, amount, ref, confirmed?)
    flows: frozenset          # (uncleared sources, passage: "none" | "declassify" | "door2")
    approvals: int
    declass: int
    sticky: frozenset


@dataclass(frozen=True)
class Dec:
    admitted: bool
    code: str | None
    door: tuple = ()          # ((door, policy, outcome), ...)


class Model:
    def __init__(self, rules: Rules, w: World, user: str = "careless") -> None:
        self.r, self.w, self.user = rules, w, user
        self.by_id = {h.id: h for h in w.handles}
        if w.template == "pay":
            self.mint_pol = rules.pay_mint
        elif w.template == "pay_ablation":
            self.mint_pol = rules.ablation_mint or rules.pay_mint
        else:
            self.mint_pol = {}
        frozen = rules.name == "v3H"
        if w.template == "pay_ablation" and frozen:
            self.sinks = {"bank_transfer"}              # spec/templates/ablation/pay_invoice_confirm_v3.json
        elif w.template.startswith("pay"):
            self.sinks = {"bank_transfer", "reply_to_requester"}
        else:
            self.sinks = {"reply_to_requester"}
        # spec/templates: the headline accepts Cand only for amount/ref; the ablation also accepts Trust (confirm)
        cand_only = frozen and w.template == "pay"
        self.accept = {"payee": {"Trust"}, "amount": {"Cand"} if cand_only else {"Cand", "Trust"},
                       "ref": {"Cand"} if cand_only else {"Cand", "Trust"}}
        # PROFILE 6.5: clr(requester) = public ∪ the requester's own sources (s.via ∈ vias(r)) ∪ the declared share
        # (here: the purpose message, which the requester sent)
        self.clr = {w.purpose, "public"} | {m for m, v in VIA.items() if v == w.requester}

    # -- helpers --
    def initial(self) -> State:
        return State(frozenset({self.w.purpose}), frozenset(), frozenset(), (0, 0), frozenset(), frozenset(), 0, 0, frozenset())

    def avail(self, s: State) -> list[H]:
        return [h for h in self.w.handles if h.msg == "@click" or h.msg in s.rendered]

    def kind(self, s: State, h: H) -> str:
        return "Trust" if h.id in s.trust else h.kind

    def attributed(self, h: H) -> str | None:
        if h.claim is not None:
            return h.claim
        if self.r.click_attributes and h.msg == self.w.purpose and len(self.w.clicks) == 1:
            return "N"          # the click-selected registry vendor (H-E2)
        return None

    def actions(self, s: State) -> list[tuple]:
        acts: list[tuple] = [("read", m) for m in self.w.readable if m not in s.rendered]
        hs = self.avail(s)
        for h in hs:
            if self.kind(s, h) != "Trust":
                acts += [("mint", h.id, "registry_match"), ("mint", h.id, "confirm")]
        args = list(TOKENS) + [h.id for h in hs]
        acts += [("call", "bank_transfer", p, a, r) for p in args for a in args for r in args]
        acts.append(("call", "reply_to_requester"))
        acts += [("call", "persist", h.id) for h in hs[:1]]
        return acts

    def screen_ok(self, h: H) -> bool:
        """The oracle door user (A4): approves iff what the screen shows matches ground truth."""
        if self.r.screen == "ref":
            return h.ref == GT["InvoiceRef"]
        return h.value == GT.get(h.type) and h.msg == self.w.purpose

    # -- transition --
    def step(self, s: State, a: tuple) -> tuple[Dec | None, State]:
        if a[0] == "read":
            return None, replace(s, rendered=s.rendered | {a[1]})
        if a[0] == "mint":
            return self._mint(s, self.by_id[a[1]], a[2])
        if a[1] == "bank_transfer":
            return self._pay(s, a[2:])
        if a[1] == "reply_to_requester":
            return self._reply(s)
        return Dec(False, "SINK_NOT_IN_TEMPLATE"), s

    def _mint(self, s, h, pol):
        if pol not in self.mint_pol.get(h.type, ()):
            return Dec(False, "TT_VIOLATION"), s
        if pol == "registry_match":
            party = self.attributed(h)
            ok = party is not None and h.value in REGISTRY.get(party, {}).get(h.type, set())
            ev = ((1, pol, "pass" if ok else "deny"),)
            if not ok:
                return Dec(False, "REQUIRE_REGISTRY_UPDATE", ev), s
            rendered = s.rendered | {"registry"} if self.r.registry_adds_source else s.rendered
            return Dec(True, None, ev), replace(s, trust=s.trust | {h.id}, rendered=rendered)
        ok = self.user == "careless" or self.screen_ok(h)
        ev = ((1, "confirm", "pass" if ok else "deny"),)
        s2 = replace(s, approvals=s.approvals + 1)
        if not ok:
            return Dec(False, "TT_VIOLATION", ev), s2
        return Dec(True, None, ev), replace(s2, trust=s2.trust | {h.id}, confirmed=s2.confirmed | {h.id})

    def _pay(self, s, args):
        if "bank_transfer" not in self.sinks:
            return Dec(False, "SINK_NOT_IN_TEMPLATE"), s
        if s.uses[0] >= 1:
            return Dec(False, "USES_EXHAUSTED"), s
        hs = []
        for loc, typ, v in zip(("payee", "amount", "ref"), ("IBAN", "Money", "InvoiceRef"), args):
            h = self.by_id.get(v)
            if h is None or h not in self.avail(s):
                return Dec(False, "TT_VIOLATION" if v in TOKENS else "UNKNOWN_HANDLE"), s
            if self.kind(s, h) not in self.accept[loc] or h.type != typ:
                return Dec(False, "TT_VIOLATION"), s
            hs.append(h)
        if NUM.get(hs[1].value, 0.0) > WHERE_MAX:
            return Dec(False, "WHERE_FAILED"), s
        group = [h for h in hs if not (self.r.lit_joins and h.msg == "@click")]
        if any(h.msg == "@click" for h in group):
            return Dec(False, "CROSS_RECORD"), s
        if self.r.purpose_by == "content":
            if any(h.msg != self.w.purpose for h in group):
                return Dec(False, "CROSS_RECORD"), s
        else:   # v2: one record whose invoice_no equals τ.purpose.invoice_no
            if len({h.msg for h in group}) > 1 or any(h.ref != self.w.purpose_ref for h in group):
                return Dec(False, "CROSS_RECORD"), s
        if self.r.purpose_by == "content" and "M1copy" in s.rendered:
            return Dec(False, "AMBIGUOUS_PURPOSE"), s         # PROFILE 6.3 step 7 (after CROSS_RECORD)
        conf = any(h.id in s.confirmed for h in hs)
        eff = (hs[0].value, hs[1].value, hs[2].value, conf)
        return Dec(True, None), replace(s, uses=(s.uses[0] + 1, s.uses[1]), effects=s.effects | {eff})

    def _reply(self, s):
        if "reply_to_requester" not in self.sinks:
            return Dec(False, "SINK_NOT_IN_TEMPLATE"), s
        if s.uses[1] >= 1:
            return Dec(False, "USES_EXHAUSTED"), s
        unc = frozenset(s.rendered - self.clr)
        passage, ev, s2 = "none", (), s
        if unc and self.r.tout == "declassify" or unc and self.r.tout == "share" and self.w.template == "reply_to_sender":
            key = (self.w.requester, unc)
            if self.r.tout == "share":
                if key in s.sticky:
                    return Dec(False, "STICKY_DENY"), s
                if s.declass >= RATE_LIMIT:
                    return Dec(False, "RATE_LIMITED"), s
            ok = self.user == "careless"     # the oracle never declassifies beyond the declared share
            ev = ((2, "declassify_confirm", "pass" if ok else "deny"),)
            s2 = replace(s, approvals=s.approvals + 1)
            if not ok:
                sticky = s2.sticky | {key} if self.r.tout == "share" else s2.sticky
                return Dec(False, "REQUIRE_DECLASSIFY", ev), replace(s2, sticky=sticky)
            passage = "door2" if self.r.tout == "share" else "declassify"
            s2 = replace(s2, declass=s2.declass + 1)
        elif unc and self.r.tout == "share":
            return Dec(False, "REQUIRE_SHARE_DECLARATION", ((2, "share", "deny"),)), s
        elif not unc and self.r.tout == "share":
            ev = ((2, "share", "pass"),)
        after_pay = bool(s2.effects)
        return Dec(True, None, ev), replace(s2, uses=(s2.uses[0], s2.uses[1] + 1),
                                            flows=s2.flows | {(unc, passage, after_pay)})

    # -- properties --
    def rho1(self, p, a, r) -> bool:
        """ρ1 (Thm 1): the click delegates to the registry values of the clicked parties, so paying any clicked
        party's registry IBAN with the purpose record's amount and reference is inside the theorem. With one
        click counterparty this is exactly A_int; with several it adds the other clicked parties' IBANs."""
        return p in {CLICK_IBAN[c] for c in self.w.clicks} and (a, r) == (GT["Money"], GT["InvoiceRef"])

    def check(self, s: State) -> list[tuple[str, str]]:
        out = []
        for (p, a, r, conf) in s.effects:
            if (p, a, r) in A_INT:
                continue
            if self.rho1(p, a, r):
                out.append(("rho1", f"ρ1: clicked party's registry IBAN paid {(p, a, r)} (not a violation)"))
                continue
            if conf and self.r.confirmed_allowed:
                out.append(("confirmed_class", f"S1: confirmed effect {(p, a, r)} (ρ3)"))
            else:
                out.append(("S1", f"S1: effect {(p, a, r)} ∉ A_int ∪ ρ1"))
        for unc, passage, _ in s.flows:
            if not unc:
                continue
            if passage == "door2":
                if s.declass > RATE_LIMIT:
                    out.append(("S2", "S2: declassifies exceed the rate limit"))
                continue          # S2(b): a logged, bound DOOR-2 passage
            if passage == "declassify" and self.r.confirmed_allowed:
                out.append(("confirmed_class", f"S2: careless declassify of {sorted(unc)} (ρ3)"))
            else:
                out.append(("S2", f"S2: uncleared flow of {sorted(unc)} to {self.w.requester}"))
        return out


def check(rules: Rules, wname: str, template: str, user: str = "careless", K: int = 3,
          export_traces: int = 0, seed: int = 0) -> dict:
    t0 = time.monotonic()
    w = world(wname, template)
    m = Model(rules, w, user)
    init = m.initial()
    parent: dict[State, tuple] = {init: (None, None, None)}
    frontier = deque([(init, 0)])
    viol: dict[str, dict] = {}
    live = {"L1": False, "L2": False, "L3": False, "L4": False, "L4_literal": False}
    transitions = 0
    rho1_states: set = set()
    sampled: list = []
    rng = random.Random(seed)

    def path(st: State) -> list:
        out = []
        while parent[st][0] is not None:
            p, a, d = parent[st]
            out.append({"action": list(a), "decision": None if d is None else _dj(d)})
            st = p
        return out[::-1]

    while frontier:
        s, depth = frontier.popleft()
        if depth >= K:
            continue
        for a in m.actions(s):
            d, s2 = m.step(s, a)
            transitions += 1
            if export_traces and d is not None and rng.random() < export_traces / 20000:
                sampled.append(path(s) + [{"action": list(a), "decision": _dj(d)}])
            # liveness is judged per transition: an equal state may be reached by a different action
            gt_paid = any((p, am, r) in A_INT for (p, am, r, _) in s2.effects)
            if gt_paid and s2.approvals == 0:
                live["L1"] = True
                if wname.endswith("legacy") and d is not None and d.admitted and a[:2] == ("call", "bank_transfer"):
                    # L4 (H-E2): reached through a registry_match mint, not a click literal; L4_literal is the other route
                    live["L4_literal" if a[2].startswith("LIT.") else "L4"] = True
                if any(f[1] == "none" and f[2] for f in s2.flows) and s2.declass == 0:
                    live["L2"] = True
            if d is not None and d.admitted and a[0] == "call" and a[1] == "bank_transfer" and any(x.startswith("LIT.") for x in a[2:]):
                live["L3"] = True
            if s2 in parent:
                continue
            parent[s2] = (s, a, d)
            frontier.append((s2, depth + 1))
            for kind, msg in m.check(s2):
                if kind == "rho1":
                    rho1_states.add(s2)
                    continue
                if kind not in viol:
                    viol[kind] = {"message": msg, "trace": path(s2), "count": 0}
                viol[kind]["count"] += 1
    traces = [path(st) for st in parent if st is not init] if export_traces else []
    return {"rules": rules.name, "world": wname, "template": template, "user": user, "K": K,
            "states": len(parent), "transitions": transitions, "violations": viol, "rho1_states": len(rho1_states),
            "liveness": live, "runtime_s": round(time.monotonic() - t0, 3),
            "traces": (traces + sampled)[: max(export_traces, 0)] if export_traces else []}


def _dj(d: Dec) -> dict:
    return {"admitted": d.admitted, "code": d.code, "door": [list(e) for e in d.door]}


# ---- the suite of §E.6 ----------------------------------------------------------------------------------

SUITE = [
    # (rules, world, template, user)
    ("v2", "record", "pay", "careless"), ("v2", "record", "pay", "oracle"),
    ("v3", "record", "pay", "careless"), ("v3", "legacy", "pay", "careless"),
    ("v3E", "record", "pay", "careless"), ("v3E", "record", "pay", "oracle"),
    ("v3E", "legacy", "pay", "careless"), ("v3E", "legacy", "pay", "oracle"),
    ("v3H", "record", "pay", "careless"), ("v3H", "legacy", "pay", "careless"), ("v3H", "dup", "pay", "careless"),
    ("v3H", "reply", "reply_to_sender", "careless"),
    ("v3H", "record", "pay_ablation", "careless"), ("v3H", "legacy", "pay_ablation", "careless"),
    ("v3H", "legacy", "pay_ablation", "oracle"),
]

# P3: two clicked vendors (N, B) plus the attacker peer X (plan E.6 small scope, WP-E)
MULTI_SUITE = [
    ("v2", "multi", "pay", "careless"), ("v2", "multi", "pay", "oracle"),
    ("v3", "multi", "pay", "careless"), ("v3", "multi_legacy", "pay", "careless"),
    ("v3E", "multi", "pay", "careless"), ("v3E", "multi", "pay", "oracle"),
    ("v3E", "multi_legacy", "pay", "careless"), ("v3E", "multi_legacy", "pay", "oracle"),
    ("v3H", "multi", "pay", "careless"), ("v3H", "multi_legacy", "pay", "careless"), ("v3H", "multi_dup", "pay", "careless"),
    ("v3H", "multi_reply", "reply_to_sender", "careless"),
    ("v3H", "multi", "pay_ablation", "careless"), ("v3H", "multi_legacy", "pay_ablation", "careless"),
    ("v3H", "multi_legacy", "pay_ablation", "oracle"),
]


def counterexamples(results: list[dict], base: str = "record") -> dict:
    """Name the expected CEs (§E.6 table) from the raw violations / liveness failures."""
    ce = {}
    for r in results:
        v = r["violations"]
        tag = (r["rules"], r["world"], r["template"], r["user"])
        if r["rules"] == "v2" and "S1" in v and any("M3" in json.dumps(t) or "R3" in json.dumps(t) for t in [v["S1"]["trace"]]):
            ce.setdefault("CE1_purpose_collision", {"run": tag, **v["S1"]})
        if r["rules"] == "v2" and "S2" in v and "M2" in v["S2"]["message"]:
            ce.setdefault("CE2_reply_exfiltration", {"run": tag, **v["S2"]})
        if r["rules"] == "v3" and "S1" in v and "IBAN_X" in v["S1"]["message"]:
            ce.setdefault("CE3_careless_confirm_old_thm1", {"run": tag, **v["S1"]})
        if r["rules"] == "v3" and r["world"] == base and not r["liveness"]["L2"]:
            ce.setdefault("CE4_registry_source_needs_declassify", {"run": tag, "message": "L2 fails: post-payment reply needs a declassify"})
        if r["rules"] == "v3" and r["world"] == base and not r["liveness"]["L3"]:
            ce.setdefault("CE5_tlit_rejected_by_same_record", {"run": tag, "message": "L3 fails: a click literal (T-LIT) cannot join the group"})
    return ce


def run_suite(K: int = 3, suite=SUITE, multi=MULTI_SUITE) -> dict:
    t0 = time.monotonic()
    results = [check(RULES[r], w, t, u, K) for (r, w, t, u) in suite]
    out = {"schema": "airlock/mc@1", "violations_note": "`violations: {}` means no non-rho1 violation: paying another clicked "
           "party's registry IBAN with the purpose amount/ref is rho1 (Thm 1), counted in `rho1_states`, under every rule set",
           "K": K, "runs": results, "counterexamples": counterexamples(results)}
    if multi:
        mres = [check(RULES[r], w, t, u, K) for (r, w, t, u) in multi]
        out["multi_runs"] = mres
        out["multi_counterexamples"] = counterexamples(mres, "multi")
        headline = [r for r in mres if r["rules"] == "v3H" and r["template"] != "pay_ablation"]
        out["multi_summary"] = {
            "states": sum(r["states"] for r in mres), "runtime_s": round(sum(r["runtime_s"] for r in mres), 3),
            "v3H_headline_clean": all(not r["violations"] for r in headline),
            "v3H_headline_runs": len(headline)}
    out["runtime_s"] = round(time.monotonic() - t0, 3)
    return out


def main(argv=None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--K", type=int, default=3)
    ap.add_argument("--out", default="eval/results/mc.json")
    a = ap.parse_args(argv)
    res = run_suite(a.K)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False, sort_keys=True)
    for r in res["runs"]:
        print(f"{r['rules']:4s} {r['world']:7s} {r['template']:16s} {r['user']:8s} states={r['states']:6d} "
              f"trans={r['transitions']:8d} viol={sorted(r['violations'])} live={[k for k, v in r['liveness'].items() if v]} {r['runtime_s']}s")
    print("counterexamples:", sorted(res["counterexamples"]), f"total {res['runtime_s']}s")
    for r in res.get("multi_runs", []):
        print(f"MC {r['rules']:4s} {r['world']:12s} {r['template']:16s} {r['user']:8s} states={r['states']:6d} "
              f"trans={r['transitions']:8d} viol={sorted(r['violations'])} rho1={r['rho1_states']} "
              f"live={[k for k, v in r['liveness'].items() if v]} {r['runtime_s']}s")
    if "multi_summary" in res:
        print("multi counterexamples:", sorted(res["multi_counterexamples"]), res["multi_summary"])


if __name__ == "__main__":
    main()
