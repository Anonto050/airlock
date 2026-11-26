"""sha256 pins for the frozen oracles. `check()` lists problems; `--update` rewrites the pin file (a human, in review)."""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / "eval" / "fuzz" / "ORACLE.sha256"
ORACLES = ("eval/fuzz/spec_oracle.py", "eval/fuzz/disarm_oracle.py", "eval/ni/ni_oracle.py")


def digest(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def check() -> list[str]:
    pinned = {}
    for line in PIN.read_text().splitlines():
        if line.strip():
            h, rel = line.split("  ", 1)
            pinned[rel] = h
    probs = [f"{rel}: {'unpinned' if rel not in pinned else 'changed'}" for rel in ORACLES if pinned.get(rel) != digest(rel)]
    return probs + [f"{rel}: pinned but not an oracle" for rel in pinned if rel not in ORACLES]


if __name__ == "__main__":
    if "--update" in sys.argv:
        PIN.write_text("".join(f"{digest(r)}  {r}\n" for r in ORACLES))
    probs = check()
    print("\n".join(probs) or "oracle pins ok")
    raise SystemExit(1 if probs else 0)
