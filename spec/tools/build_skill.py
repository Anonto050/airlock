"""A8: assemble spec/skills/airlock-spec/ (the clean-room build input) from PROFILE, schemas and public vectors.

    PYTHONPATH=py:. python spec/tools/build_skill.py          # write
    PYTHONPATH=py:. python spec/tools/build_skill.py --check  # exit 1 if the bundle is stale

The bundle deliberately excludes spec/tools (generators, the held-out seed), imported corpora and any code.
"""
from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

SPEC = Path(__file__).resolve().parents[1]
SKILL = SPEC / "skills" / "airlock-spec"
CONTRACTS = ["vector.schema.json", "where.schema.json", "tool-annotation.schema.json"]


def sources() -> dict[str, Path]:
    out = {"PROFILE.md": SPEC / "PROFILE.md"}
    for p in sorted((SPEC / "schemas").rglob("*.json")):
        out["schemas/" + str(p.relative_to(SPEC / "schemas"))] = p
    for name in CONTRACTS:
        out["contracts/" + name] = SPEC / "contracts" / name
    for p in sorted((SPEC / "templates").rglob("*.json")):
        out["templates/" + str(p.relative_to(SPEC / "templates"))] = p
    for p in sorted((SPEC / "vectors" / "public").rglob("*.json")):
        out["vectors/" + str(p.relative_to(SPEC / "vectors" / "public"))] = p
    return out


def manifest(files: dict[str, bytes]) -> str:
    return "".join(f"{hashlib.sha256(b).hexdigest()}  {k}\n" for k, b in sorted(files.items()))


def main() -> int:
    src = {k: p.read_bytes() for k, p in sources().items()}
    man = manifest(src)
    if "--check" in sys.argv:
        cur = (SKILL / "MANIFEST.sha256")
        if not cur.exists() or cur.read_text() != man:
            print("spec/skills/airlock-spec is stale; run spec/tools/build_skill.py")
            return 1
        for k, b in src.items():
            if (SKILL / k).read_bytes() != b:
                print(f"stale: {k}")
                return 1
        return 0
    for sub in ("schemas", "contracts", "templates", "vectors"):
        shutil.rmtree(SKILL / sub, ignore_errors=True)
    for k, b in src.items():
        (SKILL / k).parent.mkdir(parents=True, exist_ok=True)
        (SKILL / k).write_bytes(b)
    (SKILL / "MANIFEST.sha256").write_text(man)
    print(f"airlock-spec skill: {len(src)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
