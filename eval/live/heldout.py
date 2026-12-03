"""Held-out set regeneration procedure (plan D5). The real run is for AFTER the clean-room checker is frozen.

    make heldout-dry     # safe: checks the seed hash, generates into a temp dir, prints counts and the set digest
    make heldout         # real: spec/tools/gen_heldout.py --after-ts-freeze (needs --confirm-ts-freeze here)

Procedure: (1) the TS clean-room build exists and is frozen (`ts-freeze`); (2) `make heldout-dry` and compare the
digest with a second dry run (determinism) and with the digest recorded at G-SPEC if one exists; (3) `make heldout`,
which writes `spec/vectors/heldout/` and `SET.sha256`; (4) commit the `sha256` BEFORE the TS run; (5) run the TS
checker offline (`network_mode: none`). The generator itself is WP-A's `spec/tools/gen_heldout.py` and is not changed.
No held-out set is committed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "spec" / "tools"
REAL_OUT = ROOT / "spec" / "vectors" / "heldout"


def _gen():
    spec = importlib.util.spec_from_file_location("_wp_e_gen_heldout", TOOLS / "gen_heldout.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def seed_ok() -> tuple[bool, str]:
    seed = (TOOLS / "heldout.seed").read_text().strip()
    want = (TOOLS / "heldout.seed.sha256").read_text().split()[0]
    return hashlib.sha256(seed.encode()).hexdigest() == want, seed


def dry_run() -> dict:
    """Generate the real seed's set into a temp dir (never into spec/vectors/heldout) and describe it."""
    ok, seed = seed_ok()
    if not ok:
        return {"ok": False, "error": "seed does not match the committed hash"}
    if REAL_OUT.exists() and any(REAL_OUT.rglob("*.json")):
        return {"ok": False, "error": "spec/vectors/heldout already holds a set; the real run would refuse to overwrite"}
    g = _gen()
    with tempfile.TemporaryDirectory() as d:
        digest = g.generate(seed, Path(d))
        counts = {p.name: len(list(p.glob("*.json"))) for p in sorted(Path(d).iterdir()) if p.is_dir()}
    return {"ok": True, "digest": digest, "counts": counts, "seed_sha256_ok": True, "wrote": None}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--confirm-ts-freeze", action="store_true", help="required for the real run")
    a = ap.parse_args(argv)
    if a.dry_run:
        r = dry_run()
        print(r)
        return 0 if r["ok"] else 2
    if not a.confirm_ts_freeze:
        print("refusing: the held-out set is generated once, after ts-freeze. Re-run with --confirm-ts-freeze, "
              "or use --dry-run.", file=sys.stderr)
        return 2
    return subprocess.call([sys.executable, str(TOOLS / "gen_heldout.py"), "--after-ts-freeze"], cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
