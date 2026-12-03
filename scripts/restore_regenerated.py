"""After `make reproduce`: put back regenerated files that differ from the committed copy only in run metadata.

    python scripts/restore_regenerated.py [--keep] [file ...]

For every tracked file that the run modified (and that was clean before it, listed in argv if given), JSON
files are compared with the committed copy after dropping run-metadata keys (VOLATILE: run dates and wall-clock
seconds). If nothing else differs, the committed copy is restored, so the tree stays clean. Any other difference
is printed and the file is left modified, and the script exits 1. --keep reports without restoring."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VOLATILE = {"date", "dates", "seconds", "runtime_s"}


def strip(x):
    if isinstance(x, dict):
        return {k: strip(v) for k, v in x.items() if k not in VOLATILE}
    if isinstance(x, list):
        return [strip(v) for v in x]
    return x


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def same_but_metadata(rel: str) -> bool:
    if not rel.endswith((".json", ".jsonl")):
        return False
    old, new = git("show", f"HEAD:{rel}"), (ROOT / rel).read_text(encoding="utf-8")
    try:
        if rel.endswith(".jsonl"):
            return [strip(json.loads(l)) for l in old.splitlines() if l.strip()] == \
                   [strip(json.loads(l)) for l in new.splitlines() if l.strip()]
        return strip(json.loads(old)) == strip(json.loads(new))
    except json.JSONDecodeError:
        return False


def main() -> int:
    keep = "--keep" in sys.argv
    pre_dirty = {a for a in sys.argv[1:] if a != "--keep"}
    changed = [f for f in git("diff", "--name-only").splitlines() if f and f not in pre_dirty]
    restored, differ = [], []
    for rel in changed:
        (restored if same_but_metadata(rel) else differ).append(rel)
    if restored and not keep:
        subprocess.run(["git", "checkout", "--", *restored], cwd=ROOT, check=True)
    print(f"regenerated: {len(changed)} tracked file(s) rewritten; {len(restored)} differ only in run dates/timings"
          + ("" if keep else " (committed copies restored)"))
    for rel in differ:
        print(f"  content differs from the committed copy: {rel}")
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
