"""python -m demo [--cli | --json] [--port N] [--open]"""
from __future__ import annotations

import argparse
import json
import os
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="demo", description="AIRLOCK two-pane demo (no keys, no Docker)")
    ap.add_argument("--cli", action="store_true", help="print the same trace as text and exit")
    ap.add_argument("--json", action="store_true", help="print the trace as JSON and exit")
    ap.add_argument("--port", type=int, default=int(os.environ.get("DEMO_PORT", "8765")))
    ap.add_argument("--open", action="store_true", help="open the page in the default browser")
    a = ap.parse_args(argv)
    os.environ.setdefault("AIRLOCK_IMPL", "real")
    os.environ.setdefault("AIRLOCK_NCJ", "real")
    from .sealed_room import build_trace, render_text
    if a.cli or a.json:
        t = build_trace()
        print(json.dumps(t, indent=1, ensure_ascii=False) if a.json else render_text(t))
        return 0
    from .server import serve
    serve(a.port, a.open)
    return 0


if __name__ == "__main__":
    sys.exit(main())
