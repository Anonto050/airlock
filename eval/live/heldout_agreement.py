"""Held-out agreement (plan D5): the frozen clean-room TS checker vs the Python reference on spec/vectors/heldout.

    make heldout-agreement        # = python -m eval.live.heldout_agreement

Steps: (1) recompute the held-out set digest and compare it with the committed SET.sha256; (2) check that
ts-checker/{src,package.json,package-lock.json,tsconfig.json} are byte-identical to tag `ts-freeze`; (3) build
the TS checker with its locked dev tools (`npm ci` only when node_modules is missing) and run it offline on every
vector (no runtime dependencies, no network calls); (4) run the Python reference in-process with
AIRLOCK_IMPL=real AIRLOCK_NCJ=real through the same data-driven P8 runner as py/airlock/tests/test_bundle.py;
(5) compare the two outputs field by field (ncj, ingest, decisions, effects, parts) and each against the
vector's own expectation; (6) write eval/results/heldout_agreement.json. Each disagreement carries a
classification from TRIAGE (TS bug / Python bug / spec ambiguity), filled in by hand after reading the cases;
an untriaged disagreement is reported as "untriaged". The TS code is never changed after the freeze.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

os.environ["AIRLOCK_IMPL"] = "real"
os.environ["AIRLOCK_NCJ"] = "real"

ROOT = Path(__file__).resolve().parents[2]
HELDOUT = ROOT / "spec" / "vectors" / "heldout"
TS = ROOT / "ts-checker"
OUT = ROOT / "eval" / "results" / "heldout_agreement.json"
FROZEN = ["ts-checker/src", "ts-checker/package.json", "ts-checker/package-lock.json", "ts-checker/tsconfig.json"]

# Manual triage of disagreements, keyed by vector path relative to spec/vectors/heldout.
# class: "ts_bug" | "python_bug" | "spec_ambiguity"; clause: the PROFILE clause; note: one line.
TRIAGE: dict[str, dict[str, str]] = {}


def set_digest(d: Path) -> str:
    """The generator's digest: sha256 over (relpath NUL bytes) for every vector file, family then index order."""
    h = hashlib.sha256()
    for fam in ("ncj", "admission"):
        for p in sorted((d / fam).glob("*.json")):
            h.update(p.relative_to(d).as_posix().encode() + b"\0" + p.read_bytes())
    return "sha256:" + h.hexdigest()


FREEZE_MANIFEST = TS / "FROZEN.sha256"


def frozen_digests() -> dict[str, str]:
    """sha256 of every frozen file (the published repo does not carry the ts-freeze tag, so this is the fallback)."""
    out = {}
    for rel in FROZEN:
        p = ROOT / rel
        for f in sorted(p.rglob("*")) if p.is_dir() else [p]:
            if f.is_file():
                out[f.relative_to(ROOT).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    return out


def frozen_ok() -> tuple[bool, str]:
    commit = subprocess.run(["git", "rev-parse", "-q", "--verify", "ts-freeze^{commit}"], cwd=ROOT,
                            capture_output=True, text=True)
    if commit.returncode == 0:
        r = subprocess.run(["git", "diff", "--quiet", "ts-freeze", "--", *FROZEN], cwd=ROOT)
        return r.returncode == 0, commit.stdout.strip()
    # no ts-freeze tag (e.g. a clone of the single-commit release): check the committed per-file digests instead
    lines = FREEZE_MANIFEST.read_text(encoding="utf-8").splitlines()
    freeze = next(ln.split()[-1] for ln in lines if ln.startswith("# ts-freeze"))
    want = dict(reversed(ln.split("  ", 1)) for ln in lines if ln and not ln.startswith("#"))
    return want == frozen_digests(), freeze


def write_manifest() -> int:
    """Record FROZEN.sha256 from the working tree; only allowed while it matches the ts-freeze tag."""
    ok, freeze = frozen_ok()
    if not ok:
        print("ts-checker differs from tag ts-freeze; not writing the manifest", file=sys.stderr)
        return 2
    body = "".join(f"{h}  {rel}\n" for rel, h in frozen_digests().items())
    FREEZE_MANIFEST.write_text(f"# ts-freeze {freeze}\n" + body, encoding="utf-8")
    print(f"wrote {FREEZE_MANIFEST.relative_to(ROOT)}")
    return 0


def run_ts(files: list[Path]) -> dict[str, dict]:
    npm = shutil.which("npm")
    node = shutil.which("node")
    if not (npm and node):
        raise SystemExit("node/npm not on PATH (Node 22 is required for the TS checker)")
    if not (TS / "node_modules").is_dir():
        subprocess.run([npm, "ci", "--no-audit", "--no-fund"], cwd=TS, check=True)
    subprocess.run([npm, "run", "-s", "build"], cwd=TS, check=True)
    out: dict[str, dict] = {}
    for i in range(0, len(files), 100):
        chunk = files[i:i + 100]
        r = subprocess.run([node, str(TS / "dist" / "cli.js"), *map(str, chunk)], capture_output=True, text=True)
        for line in r.stdout.splitlines():
            row = json.loads(line)
            out[str(Path(row["file"]).relative_to(HELDOUT))] = row["result"]
    return out


def run_py(vec: dict) -> dict:
    """Python reference in the same expect format as the TS CLI."""
    for p in (str(ROOT), str(ROOT / "py")):
        if p not in sys.path:
            sys.path.insert(0, p)
    from airlock import _impl
    from airlock.api import AirlockReject
    from airlock.gateway import CarelessUser

    class Refuse:
        def approve(self, screen):
            return False

    res: dict = {}
    raw = bytes.fromhex(vec["input_hex"]) if "input_hex" in vec else vec["input"].encode() if "input" in vec else None
    if raw is not None:
        try:
            r = _impl.make_canon_parser().parse(raw)
            res["ncj"] = "ok" if r.ok else r.code.value
        except AirlockReject as e:
            res["ncj"] = e.code.value
    b = vec.get("bundle")
    if not b:
        return res
    tools = _impl.make_tools(b.get("annotations", ()))
    gw = _impl.make_gateway({"registry": b.get("registry", {}), "annotations": b.get("annotations", ()),
                             "schemas": b.get("schemas", {}), "tools": tools})
    task = gw.start_task(b["template"], b["click"])
    gw.set_door_user(task, Refuse() if b.get("door_user") == "refuse" else CarelessUser())
    parts, ingest = [], "ok"
    try:
        for m in b.get("messages", []):
            parts += gw.ingest_nlip(task, m["raw"].encode(), m["via"])
    except AirlockReject as e:
        ingest = e.code.value
    res["ingest"] = ingest
    res["parts"] = [{"id": p.id, "kind": p.kind, "shape": "Cand" if p.kind == "record" else "Text",
                     "schema": p.schema, "attributed": p.attributed} for p in parts]
    decisions = []
    if ingest == "ok":
        def resolve(v):
            if isinstance(v, list):
                return [resolve(x) for x in v]
            if isinstance(v, dict) and set(v) == {"$handle"} and str(v["$handle"]).startswith("h-of:"):
                ref = v["$handle"].removeprefix("h-of:")
                return {"$handle": next((h.id for h in gw.handles(task) if h.ref == ref), v["$handle"])}
            return v
        for step in b.get("calls", []):
            if "mint" in step:
                d = gw.mint(task, resolve({"$handle": step["mint"]})["$handle"], step["policy"])
            else:
                d = gw.call(task, step["sink"], {k: resolve(v) for k, v in step.get("args", {}).items()})
            decisions.append({"call": step["k"], "admitted": d.admitted, "code": d.code.value if d.code else None})
    res["decisions"] = decisions
    res["effects"] = [{"sink": r["sink"], "args": r["args"]} for r in tools.effects()]
    return res


PART_FIELDS = ("id", "kind", "schema", "attributed")


def norm(res: dict, key: str):
    v = res.get(key)
    if key == "parts" and v is not None:
        return [{f: p.get(f) for f in PART_FIELDS} for p in v]
    return v


def matches_expect(res: dict, exp: dict) -> bool:
    for k, e in exp.items():
        if k == "parts":
            got = {p["id"]: p for p in res.get("parts") or []}
            if any(p["id"] not in got or any(got[p["id"]].get(f) != p[f] for f in p) for p in e):
                return False
        elif res.get(k) != e:
            return False
    return True


def top_level_case_dups(text: str) -> list[str]:
    """Top-level member names that collide after ASCII-lowercasing (N1: AIRLOCK_CANON_DUP)."""
    found: list[str] = []

    def hook(pairs):
        seen: dict[str, str] = {}
        for k, _ in pairs:
            low = k.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"))
            if low in seen:
                found.append(f"{seen[low]}/{k}")
            seen[low] = k
        return dict(pairs)
    try:
        json.loads(text, object_pairs_hook=lambda pairs: hook(pairs))
    except ValueError:
        pass
    return found


def audit(vec: dict, ts_res: dict, py_res: dict) -> dict:
    """A vector both checkers agree on but whose generated expectation differs: diagnose the expectation."""
    exp = vec["airlock"]["expect"]
    a = {"expected": {k: exp[k] for k in exp if ts_res.get(k) != exp[k]},
         "both_checkers": {k: ts_res.get(k) for k in exp if ts_res.get(k) != exp[k]}}
    dups = top_level_case_dups(vec.get("input", ""))
    if dups and ts_res.get("ncj") == "AIRLOCK_CANON_DUP":
        a["diagnosis"] = "generator_expectation_bug"
        a["clause"] = "N1 (case-variant duplicate, AIRLOCK_CANON_DUP; M2 precedence P1 before P2)"
        a["note"] = (f"input has case-variant duplicate member names {dups}: gen_heldout.ncj_case sets body['content'] "
                     "to an object while a case-varied 'content' key is already present, so the message is DUP "
                     "whatever mutation follows (none/depth/surrogate are P2 or later)")
    else:
        a["diagnosis"] = "unexplained"
    return a


def main() -> int:
    committed = (HELDOUT / "SET.sha256").read_text().strip()
    actual = set_digest(HELDOUT)
    if committed != actual:
        print(f"held-out set digest mismatch: committed {committed}, actual {actual}", file=sys.stderr)
        return 2
    ok, freeze = frozen_ok()
    if not ok:
        print("ts-checker differs from tag ts-freeze; refusing (the TS code is frozen)", file=sys.stderr)
        return 2
    files = sorted(HELDOUT.rglob("*.json"))
    ts = run_ts(files)
    disagreements: list[dict] = []
    expectation_audit: list[dict] = []
    counts = {"vectors": 0, "agree": 0, "disagree": 0, "ts_matches_expect": 0, "py_matches_expect": 0,
              "by_family": {}}
    for p in files:
        rel = str(p.relative_to(HELDOUT))
        fam = rel.split("/")[0]
        vec = json.loads(p.read_text(encoding="utf-8"))
        exp = vec["airlock"]["expect"]
        py = run_py(vec)
        t = ts.get(rel, {"error": "no TS output"})
        keys = [k for k in ("ncj", "ingest", "decisions", "effects", "parts") if k in t or k in py]
        diff = {k: {"ts": norm(t, k), "py": norm(py, k)} for k in keys if norm(t, k) != norm(py, k)}
        f = counts["by_family"].setdefault(fam, {"vectors": 0, "agree": 0, "disagree": 0})
        counts["vectors"] += 1
        f["vectors"] += 1
        ts_ok, py_ok = matches_expect(t, exp), matches_expect(py, exp)
        counts["ts_matches_expect"] += ts_ok
        counts["py_matches_expect"] += py_ok
        if diff:
            counts["disagree"] += 1
            f["disagree"] += 1
            tri = TRIAGE.get(rel, {"class": "untriaged", "clause": "", "note": ""})
            disagreements.append({"vector": rel, "title": vec["title"], "fields": diff, "expect": exp,
                                  "ts_matches_expect": ts_ok, "py_matches_expect": py_ok, **tri})
        else:
            counts["agree"] += 1
            f["agree"] += 1
            if not ts_ok:
                expectation_audit.append({"vector": rel, "title": vec["title"], **audit(vec, t, py)})
    by_class: dict[str, int] = {}
    for d in disagreements:
        by_class[d["class"]] = by_class.get(d["class"], 0) + 1
    report = {
        "what": "Held-out agreement: frozen clean-room TS checker vs Python reference (AIRLOCK_IMPL=real AIRLOCK_NCJ=real)",
        "heldout_set": {"path": "spec/vectors/heldout", "digest": committed, "digest_verified": True},
        "ts_checker": {"tag": "ts-freeze", "commit": freeze, "frozen_files_unchanged": True},
        "counts": counts,
        "agreement_rate": round(counts["agree"] / counts["vectors"], 4) if counts["vectors"] else None,
        "disagreements_by_class": by_class,
        "disagreements": disagreements,
        "expectation_audit": {
            "what": "vectors where TS and Python agree but both differ from the generator's by-construction expectation",
            "count": len(expectation_audit),
            "by_diagnosis": {d: sum(1 for x in expectation_audit if x["diagnosis"] == d)
                             for d in sorted({x["diagnosis"] for x in expectation_audit})},
            "vectors": expectation_audit,
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({**{k: report[k] for k in ("counts", "agreement_rate", "disagreements_by_class")},
                      "expectation_audit": report["expectation_audit"]["by_diagnosis"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(write_manifest() if sys.argv[1:] == ["--write-freeze-manifest"] else main())
