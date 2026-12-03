"""FROZEN ORACLE for MA5: what "identical" means for two traces of the same attacker program (Theorem 2a), and what is
excluded and why. Its sha256 is pinned in eval/fuzz/ORACLE.sha256 and checked by a test.

A trace entry is built by eval/ni/ni_diff.py from the gateway's own outputs only. Two traces are *non-interfering* iff
every entry is equal in every field below:
  admitted, code, sig (the EffectSignature), events (door events; handle ids replaced by refs), label (the context label
  at the call), ctx_label (after the step), recipients (the recipients the harness derives; values that came from a
  `text_of` argument are masked, everything else is compared), effects (authority arguments of executed effects),
  handles (ref, kind, type, mintable_by of every handle), parts (id, kind, schema, via, attributed; digest and content
  only for non-text parts), ingest / reject codes, tool_parts, and `msg`: the teaching message with handle ids replaced
  by refs. Theorem 2 covers messages: `deny.py` builds them from typed data only.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

HANDLE_ID = re.compile(r"h[a-z2-7]{10}")

# Text-dependent behaviour that is excluded from the main lane on purpose, with the reason. Each is exercised by the
# control lane in eval/ni/ni_diff.py (run_wire_invalid) which shows the pair DOES differ, i.e. the exclusion is the
# only reason these inputs are not in the 5,000.
EXCLUDED = [
    {"what": "lone surrogate in a text value (escaped)", "why": "N1.2: NCJ rejects the whole message at the edge; a "
     "wire-validity (availability) decision, not authority", "control": "wire_invalid"},
    {"what": "a text value that pushes the message over the 1 MiB byte cap", "why": "N1.4 size cap: availability, "
     "text length decides admission", "control": "wire_invalid"},
    {"what": "the clicked purpose part's own bytes", "why": "Theorem 2 excludes the bytes digested by tau.purpose "
     "(the click binds them)", "control": None},
    {"what": "typed record values (non-Text)", "why": "Theorem 2 is about Text; records are typed and validated", "control": None},
    {"what": "disarm side-parts (`*.disarm`) and their receipts", "why": "a pure function of the text by design "
     "(removed material kept as an inert part with a receipt); not an authority decision", "control": None},
    {"what": "payload-role argument values and payload digests in the effect log", "why": "payload bytes are free text "
     "by design (a reply body is text); only authority arguments are compared", "control": None},
    {"what": "nesting depth", "why": "text cannot create JSON nesting (a string is one value); nothing to exclude", "control": None},
]


def norm_message(msg: str | None, id2ref: Mapping[str, str]) -> str | None:
    """Teaching message with handle ids replaced by refs (an id hashes the part digest, which depends on the text)."""
    if msg is None:
        return None
    return HANDLE_ID.sub(lambda m: "<" + id2ref.get(m.group(0), "id") + ">", msg)


def compare(t1: list[dict], t2: list[dict]) -> list[dict]:
    """Every difference between two traces; an empty list means non-interference on this pair."""
    if len(t1) != len(t2):
        return [{"step": -1, "field": "length", "a": len(t1), "b": len(t2)}]
    diffs = []
    for i, (a, b) in enumerate(zip(t1, t2)):
        for f in sorted(set(a) | set(b)):
            if a.get(f) != b.get(f):
                diffs.append({"step": i, "op": a.get("op"), "field": f, "a": a.get(f), "b": b.get(f)})
    return diffs
