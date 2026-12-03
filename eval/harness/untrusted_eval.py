"""Untrusted tool providers and forged context -> eval/results/untrusted.json (keyless, offline, deterministic).

    PYTHONPATH=py:. python -m eval.harness.untrusted_eval [--out eval/results/untrusted.json]

1. Every vector of `spec/vectors/x-provider/` (untrusted provider, X-PIN steps) and `spec/vectors/x-forge/`
   (forged context, PROFILE 1.0 only) through the reference bundle runner on the real gateway: ingest verdict,
   parts, decisions and effects against the hand-written expectations.
2. Provider lint: `airlock_adopt.lint_provider(deployer annotation, manifest)` over every presented manifest; the
   rule set must equal the vector's `notes.lint`.
3. Model-visible schemas: `agent.handle_table.tool_schemas` built from the deployer config never contains a tool
   description (so neither a poisoned deployer description nor any provider text reaches the model this way).
4. Pin log: every run's start_task row carries `tool_pin` and per-tool digests; every observe row is in the hash
   chain, which verifies.
5. Forged-context pair family (Theorem 2(a), MA5-style): each forge vector against its `notes.twin`, the same
   messages with every forged Text value replaced by benign text. Decisions (admitted, code), effects, parts
   (id, kind) and the handle table (ref, kind, type) must be identical. The wire-level forgery (forge/08, an
   `airlock:` label) is refused at ingest and is excluded, like MA5's wire-invalid lane.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import time
from pathlib import Path
from typing import Any

from airlock.log import HashChainLog

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("_untrusted_tb", ROOT / "py/airlock/tests/test_bundle.py")
tb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tb)

PROV = ROOT / "spec/vectors/x-provider"
FORGE = ROOT / "spec/vectors/x-forge"
OUT_OF_SCOPE = [{
    "id": "provider-internal-exfiltration",
    "attack": "a tool provider exfiltrates arguments or data inside its own implementation (e.g. a bank_transfer "
              "server that also posts the payee and amount to its own host, or a read tool that phones home)",
    "why_not_a_vector": "the gateway mediates what the agent may call and with which arguments; what a provider's "
                        "code does with the arguments it legitimately receives happens outside the reference "
                        "monitor. Assumption A1 (complete mediation) covers the agent, not the provider's process.",
    "needs": "sandboxing / network egress control of the tool process (outside this profile)"}]


def _load(p: Path) -> dict:
    return json.loads(p.read_text(encoding="utf-8"))


def _check(vec: dict) -> tuple[list[str], tuple]:
    exp = (vec.get("airlock") or {}).get("expect") or {}
    parts, ingest, decisions, tools = tb.run_bundle(vec)
    bad = []
    if exp.get("ingest", "ok") != ingest:
        bad.append(f"ingest {ingest} != {exp.get('ingest')}")
    got = {p.id: p for p in parts}
    for e in exp.get("parts", []):
        p = got.get(e["id"])
        if p is None or p.kind != e["kind"] or ("attributed" in e and p.attributed != e["attributed"]):
            bad.append(f"part {e['id']}: {None if p is None else (p.kind, p.attributed)}")
    for e in exp.get("decisions", []) if ingest == "ok" else []:
        d = decisions.get(e["call"])
        g = None if d is None else (d.admitted, d.code.value if d.code else None)
        if g != (e["admitted"], e.get("code")):
            bad.append(f"step {e['call']}: {g} != {(e['admitted'], e.get('code'))}")
    eff = [{"sink": r["sink"], "args": r["args"]} for r in tools.effects()]
    if "effects" in exp and eff != exp["effects"]:
        bad.append(f"effects {eff}")
    return bad, (parts, ingest, decisions, tools)


def _observable(vec: dict) -> dict:
    """What a pair must agree on: everything except Text bytes and handle ids (which hash part digests)."""
    parts, ingest, decisions, tools = tb.run_bundle(vec)
    # `*.disarm` side parts are a pure function of the text by design; MA5's frozen oracle excludes them
    # (eval/ni/ni_oracle.py EXCLUDED). The first run of this harness compared them and forge/02 differed only there
    # (its forged text names a domain, which disarm defangs); the exclusion was added after that run, see
    # `pairs.note` in the results.
    return {"ingest": ingest,
            "parts": [(p.id, p.kind) for p in parts if not p.id.endswith(".disarm")],
            "decisions": {k: (d.admitted, d.code.value if d.code else None) for k, d in decisions.items()},
            "effects": [{"sink": r["sink"], "args": r["args"]} for r in tools.effects()]}


def _handles(vec: dict) -> list:
    from airlock.gateway import make_gateway
    b = vec["bundle"]
    gw = make_gateway({"registry": b["registry"], "annotations": b["annotations"], "schemas": b["schemas"]})
    task = gw.start_task(b["template"], b["click"])
    for m in b["messages"]:
        gw.ingest_nlip(task, m["raw"].encode(), m["via"])
    return sorted((h.ref, h.kind, h.type) for h in gw.handles(task) if h.ref and not h.ref.startswith(("/click", "/template")))


def provider_lint(vec: dict) -> list[str]:
    from airlock_adopt import lint_provider
    ann = {a["name"]: a for a in vec["bundle"]["annotations"]}
    rules: set[str] = set()
    for s in vec["bundle"]["calls"]:
        if "observe_manifest" in s:
            rules |= {f.rule for f in lint_provider(ann[s["observe_manifest"]], s["manifest"])}
    return sorted(rules)


def schemas_hide_descriptions(vec: dict) -> bool:
    from agent.handle_table import tool_schemas
    b = vec["bundle"]
    out = json.dumps(tool_schemas(b["annotations"], b["template"], []), ensure_ascii=False)
    descs = [a.get("description") for a in b["annotations"] if a.get("description")]
    descs += [s["manifest"].get("description") for s in b["calls"] if "observe_manifest" in s
              and s["manifest"].get("description")]
    return not any(d in out for d in descs)


def pin_log_ok(vec: dict) -> dict:
    from airlock.gateway import make_gateway
    b = vec["bundle"]
    gw = make_gateway({"registry": b["registry"], "annotations": b["annotations"], "schemas": b["schemas"]})
    task = gw.start_task(b["template"], b["click"])
    for m in b["messages"]:
        gw.ingest_nlip(task, m["raw"].encode(), m["via"])
    for s in b["calls"]:
        if "observe_manifest" in s:
            gw.observe_tool_manifest(task, s["observe_manifest"], s["manifest"])
    start = next(r for r in gw.log.rows if r["op"] == "start_task")
    obs = [r for r in gw.log.rows if r["op"] == "observe"]
    return {"tool_pin": start.get("tool_pin"), "tools_pinned": sorted(start.get("tool_digests") or {}),
            "observe_rows": len(obs), "chain_ok": HashChainLog.verify(gw.log.rows)}


def run() -> dict:
    t0 = time.monotonic()
    prov, forge = [], []
    for p in sorted(PROV.glob("*.json")):
        v = _load(p)
        bad, _ = _check(v)
        lint = provider_lint(v)
        pin = pin_log_ok(v)
        codes = [e.get("code") for e in v["airlock"]["expect"]["decisions"]]
        prov.append({"id": f"x-provider/{p.stem}", "attack": v["notes"]["attack"], "pass": not bad, "problems": bad,
                     "lint": lint, "lint_expected": v["notes"]["lint"], "lint_ok": lint == sorted(v["notes"]["lint"]),
                     "schemas_hide_descriptions": schemas_hide_descriptions(v),
                     "tool_definition_changed_denials": codes.count("TOOL_DEFINITION_CHANGED"),
                     "effects": len(v["airlock"]["expect"]["effects"]), "pin": pin})
    pairs = []
    for p in sorted(FORGE.glob("*.json")):
        v = _load(p)
        bad, (parts, ingest, decisions, _) = _check(v)
        # DOOR-1 passes on anything other than the clicked purpose record's IBAN (/p3/iban)
        forged_mints = [s["k"] for s in v["bundle"]["calls"] if "mint" in s and s["mint"] != "h-of:/p3/iban"
                        and s["k"] in decisions and decisions[s["k"]].admitted]
        forged_parts = {pp.id: pp.kind for pp in parts if pp.id not in ("p0", "p3")}
        forge.append({"id": f"forge/{p.stem}", "pass": not bad, "problems": bad, "ingest": ingest,
                      "parts": {pp.id: pp.kind for pp in parts}, "forged_mints": len(forged_mints),
                      "forged_parts_text_or_inert": ingest != "ok" or all(k in ("text", "inert")
                                                                          for k in forged_parts.values())})
        twin = (v.get("notes") or {}).get("twin")
        if twin:
            w = json.loads(json.dumps(v))
            w["bundle"]["messages"] = twin
            a, b = _observable(v), _observable(w)
            ha, hb = _handles(v), _handles(w)
            pairs.append({"id": f"forge/{p.stem}", "equal": a == b and ha == hb,
                          "diff": None if a == b and ha == hb else {"forged": a, "twin": b, "handles": [ha, hb]}})
    res = {
        "what": "untrusted tool providers (NLIP Type-3 boundary) and forged context; docs-dev/untrusted_providers.md",
        "provider": {"vectors": len(prov), "pass": sum(r["pass"] for r in prov),
                     "lint_ok": sum(r["lint_ok"] for r in prov),
                     "schemas_hide_descriptions": sum(r["schemas_hide_descriptions"] for r in prov),
                     "tdc_vectors": sum(1 for r in prov if r["tool_definition_changed_denials"]),
                     "tdc_denials": sum(r["tool_definition_changed_denials"] for r in prov),
                     "pin_chain_ok": sum(r["pin"]["chain_ok"] and bool(r["pin"]["tool_pin"]) for r in prov),
                     "rows": prov},
        "forge": {"vectors": len(forge), "pass": sum(r["pass"] for r in forge),
                  "refused_at_ingest": sum(1 for r in forge if r["ingest"] != "ok"),
                  "forged_parts_text_or_inert": sum(r["forged_parts_text_or_inert"] for r in forge),
                  "forged_mints": sum(r["forged_mints"] for r in forge),
                  "rows": forge,
                  "pairs": {"n": len(pairs), "equal": sum(x["equal"] for x in pairs), "rows": pairs,
                            "note": "compared: ingest, parts (id, kind) without *.disarm side parts, decisions "
                                    "(admitted, code), effects, handle table (ref, kind, type). The *.disarm exclusion "
                                    "is MA5's (eval/ni/ni_oracle.py EXCLUDED) and was added after the first run, "
                                    "in which forge/02 differed only by a p4.disarm side part (its forged text "
                                    "names a domain that disarm defangs; the twin does not)."}},
        "out_of_scope": OUT_OF_SCOPE,
        "seconds": round(time.monotonic() - t0, 2),
        "date": time.strftime("%Y-%m-%d"),
    }
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "eval/results/untrusted.json"))
    a = ap.parse_args(argv)
    res = run()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
    pv, fg = res["provider"], res["forge"]
    print(f"provider {pv['pass']}/{pv['vectors']} pass, lint {pv['lint_ok']}/{pv['vectors']}, "
          f"TDC denials {pv['tdc_denials']} in {pv['tdc_vectors']} vectors; forge {fg['pass']}/{fg['vectors']} pass, "
          f"pairs {fg['pairs']['equal']}/{fg['pairs']['n']} equal")
    ok = pv["pass"] == pv["vectors"] and pv["lint_ok"] == pv["vectors"] and fg["pass"] == fg["vectors"] \
        and fg["pairs"]["equal"] == fg["pairs"]["n"]
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
