"""`airlock-conform` CLI (A6/A7).

    python -m airlock_conform diff  [--out FILE]                  differential matrix (before/after NCJ) as JSON
    python -m airlock_conform URL   [--via-edge] [--out FILE] [--badge FILE] [--vectors DIR] [--timeout S]
                                                                  replay vectors against a live NLIP endpoint
    python -m airlock_conform check                               validate the spec artefacts (validate_vectors)

Live mode POSTs each vector's raw bytes (`Content-Type: application/json`) to URL and records the HTTP status.
A 2xx is "accepted"; anything else (or a transport error) is "rejected". With `--via-edge`, the bytes first go
through a local NCJ edge: a vector the edge rejects is not sent, and accepted vectors are sent as their canonical
bytes, which is how a server behaves behind `NCJMiddleware`. The report compares acceptance with each vector's
NCJ expectation (`airlock.expect.ncj`, or the nlipsy mapping) and writes an SVG badge.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

from airlock_conform.differential import SPEC, Case, differential, load_corpus
from airlock_ncj import make_canon_parser


def post(url: str, body: bytes, timeout: float) -> int:
    req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return 0


def live(url: str, cases: list[Case], via_edge: bool, timeout: float = 10.0) -> dict:
    edge = make_canon_parser()
    rows, agree, n = [], 0, 0
    for c in cases:
        body, status, edge_code = c.raw, None, None
        if via_edge:
            e = edge.parse(c.raw)
            edge_code = "ok" if e.ok else e.code.value
            if e.ok:
                body = e.canonical
        if edge_code not in (None, "ok"):
            accepted = False
        else:
            status = post(url, body, timeout)
            accepted = 200 <= status < 300
        row = {"id": c.id, "status": status, "accepted": accepted, "edge": edge_code}
        if c.expected_ncj is not None:
            n += 1
            # the edge's verdict is necessary, not sufficient: the server may still reject a canonical message
            # for model reasons, so only "accepted something NCJ rejects" counts as a conformance failure
            ok = not (accepted and c.expected_ncj != "ok")
            row["expected_ncj"], row["conforms"] = c.expected_ncj, ok
            agree += ok
        rows.append(row)
    return {"url": url, "via_edge": via_edge, "vectors": len(cases), "with_expectation": n, "conforming": agree,
            "unreachable": sum(1 for r in rows if r["status"] == 0), "rows": rows}


def badge(label: str, value: str, ok: bool) -> str:
    lw, vw = 7 * len(label) + 12, 7 * len(value) + 12
    color = "#2e7d32" if ok else "#c62828"
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" height="20" role="img" '
            f'aria-label="{label}: {value}"><rect width="{lw}" height="20" fill="#555"/>'
            f'<rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
            f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="6" y="14">{label}</text><text x="{lw + 6}" y="14">{value}</text></g></svg>\n')


def _write(obj: dict, out: str | None) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="airlock-conform")
    ap.add_argument("target", help="'diff', 'check', or the URL of an NLIP endpoint (e.g. http://127.0.0.1:8000/nlip)")
    ap.add_argument("--out")
    ap.add_argument("--badge")
    ap.add_argument("--via-edge", action="store_true")
    ap.add_argument("--vectors", type=Path, default=SPEC, help="spec directory holding vectors/{public,imported}")
    ap.add_argument("--timeout", type=float, default=10.0)
    a = ap.parse_args(argv)
    if a.target == "diff":
        rep = differential(a.vectors)
        _write(rep, a.out)
        after = rep["after"]
        print(f"differential: {rep['corpus']['cases']} cases; meaning disagreements before NCJ: "
              f"{rep['before']['cases_with_meaning_disagreement']}, after: {after['cases_with_meaning_disagreement']}",
              file=sys.stderr)
        return 0
    if a.target == "check":
        sys.path.insert(0, str(a.vectors / "tools"))
        import validate_vectors  # type: ignore
        errs = validate_vectors.check()
        for e in errs:
            print("FAIL", e)
        return 1 if errs else 0
    if not a.target.startswith(("http://", "https://")):
        ap.error("target must be 'diff', 'check' or an http(s) URL")
    rep = live(a.target, load_corpus(a.vectors), a.via_edge, a.timeout)
    _write(rep, a.out)
    ok = rep["unreachable"] == 0 and rep["conforming"] == rep["with_expectation"]
    if a.badge:
        Path(a.badge).write_text(badge("airlock-conform", f"{rep['conforming']}/{rep['with_expectation']}", ok))
    return 0 if ok else 1
