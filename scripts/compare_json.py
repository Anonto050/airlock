"""Compare a regenerated JSON result with the committed one, ignoring some keys.

    python scripts/compare_json.py COMMITTED REGENERATED --ignore SUBSTR [--ignore SUBSTR ...]

Keys whose name contains any SUBSTR (and run-metadata keys: dates, timings) are dropped on both sides first.
Used by `make drift20` without the third-party SDKs: everything except the real-SDK columns must match."""
from __future__ import annotations

import argparse
import json
import sys

VOLATILE = {"date", "dates", "seconds", "runtime_s"}


def strip(x, ignore):
    if isinstance(x, dict):
        return {k: strip(v, ignore) for k, v in x.items()
                if k not in VOLATILE and not any(s in k for s in ignore)}
    if isinstance(x, list):
        return [strip(v, ignore) for v in x]
    return x


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("committed")
    ap.add_argument("regenerated")
    ap.add_argument("--ignore", action="append", default=[])
    a = ap.parse_args()
    old = strip(json.load(open(a.committed, encoding="utf-8")), a.ignore)
    new = strip(json.load(open(a.regenerated, encoding="utf-8")), a.ignore)
    if old != new:
        print(f"compare: {a.regenerated} differs from {a.committed} (ignoring {a.ignore})")
        return 1
    print(f"compare: regenerated result matches {a.committed} (ignoring {', '.join(a.ignore) or 'nothing'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
