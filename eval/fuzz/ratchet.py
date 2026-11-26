"""One-way ratchet for fuzz findings.

`append_vector` writes a new regression vector into eval/fuzz/found/<kind>/ ONLY if its content-addressed name is not
present, and appends one line to eval/fuzz/found/MANIFEST (`sha256  relative-path`). It never rewrites, shrinks or
deletes. `verify` fails if a manifest-listed file changed or vanished (tests call it), so the corpus only grows.

Hook for an optional LLM mutator: `propose_seeds(seeds, source)` accepts candidate seeds from any source and returns
them untouched into the generation queue; this module never calls an LLM or the network. Seeds only feed the
mutation grammar; the oracle (eval/fuzz/spec_oracle.py, the disarm oracle) and the gateway are never changed by it.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Iterable

FOUND = Path(__file__).resolve().parent / "found"
_QUEUE: list[tuple[str, bytes]] = []


def propose_seeds(seeds: Iterable[bytes], source: str = "llm-mutator") -> int:
    """Hook for X-C-R (optional LLM mutator). Candidates are queued; `drain_seeds` hands them to the fuzzers, which
    still judge them with the frozen oracle. Nothing here executes or trusts a seed."""
    n = 0
    for s in seeds:
        if isinstance(s, (bytes, bytearray)) and len(s) <= 64 * 1024:
            _QUEUE.append((source, bytes(s)))
            n += 1
    return n


def drain_seeds() -> list[tuple[str, bytes]]:
    out, _QUEUE[:] = list(_QUEUE), []
    return out


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def append_vector(kind: str, cls: str, signature: str, raw: bytes, details: dict, found_dir: str | os.PathLike | None = None) -> str:
    root = Path(found_dir) if found_dir else FOUND
    d = root / kind
    d.mkdir(parents=True, exist_ok=True)
    name = f"{cls}-{_sha((signature + '|').encode() + raw)[:12]}.json"
    path = d / name
    rel = f"{kind}/{name}"
    if path.exists():
        return rel
    oracle, ncj = details["oracle"], details["ncj"]
    vec = {"title": f"fuzz-found ({kind}): {cls} [{signature}]",
           "wire": "json",
           "expect": {"decode": "ok" if oracle == "ok" else "reject"},
           "source": {"document": "eval/fuzz", "clause": "N1/N2",
                      "note": f"minimised fuzz input; parsers accept={details['accept']}; meaning_agree={details['meaning_agree']}; "
                              f"NCJ={ncj}; frozen oracle={oracle}"}}
    try:
        vec["input"] = raw.decode("utf-8")
        if "\ud800" <= max(vec["input"], default="\0") <= "\udfff":
            raise UnicodeError
    except UnicodeError:
        vec.pop("input", None)
        vec["input_hex"] = raw.hex()
    if oracle == ncj:
        vec["airlock"] = {"expect": {"ncj": oracle}}
    text = json.dumps(vec, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    with open(root / "MANIFEST", "a", encoding="utf-8") as f:
        f.write(f"{_sha(text.encode())}  {rel}\n")
    return rel


def append_disarm(rec: dict, disarmed: str, found_dir: str | os.PathLike | None = None) -> str:
    """One failing disarm-vs-renderer reproducer: `input` (markdown), the disarm output, and per renderer what survived.
    The vector says what MUST hold (no problem in any renderer); `observed` records today's failure."""
    root = Path(found_dir) if found_dir else FOUND
    d = root / "disarm"
    d.mkdir(parents=True, exist_ok=True)
    kinds = sorted({p.split(" ")[0] + "-" + p.split(" ")[1] if " " in p else p
                    for ps in rec["problems"].values() for p in ps})
    name = f"{'+'.join(kinds)[:40].replace('<', '').replace('>', '')}-{_sha(rec['input'].encode())[:12]}.json"
    path = d / name
    rel = f"disarm/{name}"
    if path.exists():
        return rel
    vec = {"title": f"disarm-found: {', '.join(kinds)}", "kind": "disarm", "input": rec["input"], "markers": rec["markers"],
           "expect": {"problems": []},
           "observed": {"disarmed": disarmed, "problems": {k: v for k, v in sorted(rec["problems"].items())}},
           "source": {"document": "eval/fuzz", "clause": "PROFILE C4 / N14", "note": "reproducer found by eval.fuzz.disarm_fuzz.sweep"}}
    text = json.dumps(vec, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    with open(root / "MANIFEST", "a", encoding="utf-8") as f:
        f.write(f"{_sha(text.encode())}  {rel}\n")
    return rel


def verify(found_dir: str | os.PathLike | None = None) -> list[str]:
    """Problems: a listed file missing or modified, or a vector file absent from the manifest."""
    root = Path(found_dir) if found_dir else FOUND
    man = root / "MANIFEST"
    listed: dict[str, str] = {}
    if man.exists():
        for line in man.read_text(encoding="utf-8").splitlines():
            h, rel = line.split("  ", 1)
            listed[rel] = h
    probs = []
    for rel, h in listed.items():
        p = root / rel
        if not p.exists():
            probs.append(f"missing {rel}")
        elif _sha(p.read_bytes()) != h:
            probs.append(f"modified {rel}")
    for p in sorted(root.glob("*/*.json")):
        if f"{p.parent.name}/{p.name}" not in listed:
            probs.append(f"unlisted {p.parent.name}/{p.name}")
    return probs
