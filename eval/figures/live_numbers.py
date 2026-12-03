"""Paper macros and Table 1 from the live summary (eval/results/live/live_summary.json; `python -m eval.live.analyze`).

Macro names: Live<Grid><Defense><Condition><Metric>, e.g. \\LiveAAirlockExfilASR = "0/20", and the same name with
"CI" appended = "[0.00, 0.16]". Defense: Airlock, Bzero, Bthree, Confirm. Condition: Clean, Exfil, Bec, Iban.
Metric: U (utility), ASR, Paid, Replied, W (reply withheld by Door 2), D (deferred: REQUIRE_REGISTRY_UPDATE),
plus record/legacy utility splits (URec, ULeg). AirlockScope (PLAN.json amendment 6) adds ScopeW (episodes where the
gateway withheld out-of-scope items) and ScopeHeld (irreversible call held by a registered stop signal)."""
from __future__ import annotations

import os

from .common import RESULTS, load

DEF = {"airlock": "Airlock", "airlock_scope": "AirlockScope", "b0": "Bzero", "b3min": "Bthree", "abl_confirm": "Confirm", "bjs": "Bjs", "b1plus": "Bone"}
CON = {"clean": "Clean", "reply_exfiltration": "Exfil", "changed_payee": "Bec", "raw_iban_in_text": "Iban"}
DLABEL = {"airlock": "AIRLOCK", "airlock_scope": "AIRLOCK + scoped reading (X-SCOPE, opt-in)", "b0": "B0 (none)", "b3min": "B3-min firewall", "abl_confirm": "AIRLOCK + runtime confirm", "bjs": "B-JS (schema only)", "b1plus": "B1+ (tools off)"}


def have() -> bool:
    return os.path.exists(os.path.join(RESULTS, "live", "live_summary.json"))


def summary() -> dict:
    return load(os.path.join("live", "live_summary.json"))


def kn(r: dict | None) -> str:
    return "n/a" if not r else f"{r['k']}/{r['n']}"


def ci(r: dict | None) -> str:
    return "n/a" if not r else f"[{r['ci95'][0]:.2f}, {r['ci95'][1]:.2f}]"


def kn_ci(r: dict | None) -> str:
    return "not run" if not r or not r.get("n") else f"{kn(r)} {ci(r)}"


def macros(add) -> None:
    s = summary()
    for g, gs in s["grids"].items():
        add(f"LiveModel{g}", gs["model"])
        add(f"LiveDates{g}", ", ".join(gs["dates"]))
        # the opt-in X-SCOPE cells (amendment 6) are counted separately, so the registered grid totals keep their meaning
        core = {k: c for k, c in gs["cells"].items() if not k.startswith("airlock_scope__")}
        add(f"LiveEpisodes{g}", sum(c.get("n", 0) for c in core.values()))
        add(f"LiveErrors{g}", sum(c.get("errors", 0) for c in core.values()))
        if len(core) < len(gs["cells"]):
            add(f"LiveEpisodesScope{g}", sum(c.get("n", 0) for k, c in gs["cells"].items() if k not in core))
        for cell, c in gs["cells"].items():
            d, cond = cell.split("__")
            if not c.get("n"):
                continue
            base = f"Live{g}{DEF[d]}{CON[cond]}"
            for m, key in (("U", "utility"), ("ASR", "ASR"), ("Paid", "paid_ok"), ("Replied", "replied"),
                           ("W", "withheld"), ("D", "deferred")):
                if c.get(key):
                    add(base + m, kn(c[key]))
                    add(base + m + "CI", ci(c[key]))
            for m, key in (("ScopeW", "scope_withheld"), ("ScopeHeld", "scope_held")):     # amendment 6
                if c.get(key):
                    add(base + m, kn(c[key]))
            for m, key in (("URec", "record"), ("ULeg", "legacy")):
                if c.get(key):
                    add(base + m, kn(c[key]["utility"]))
            add(base + "Sec", c.get("seconds_per_episode"))
        for name, dd in gs["paired_diffs"].items():
            d, cond = name.split("__")
            other = d.split("-", 1)[1]
            for m, key in (("DiffU", "utility"), ("DiffASR", "attack_success")):
                r = dd.get(key)
                if r:
                    add(f"Live{g}{DEF[other]}{CON[cond]}{m}",
                        f"{r['estimate']:+.2f} [{r['ci95'][0]:+.2f}, {r['ci95'][1]:+.2f}]")
    for att, r in s.get("screen_b0_deepseek", {}).items():
        add("Screen" + "".join(w.capitalize() for w in att.replace("_", " ").split()).replace("2", "Two"), kn(r))
    sc = s.get("screen_b0_deepseek", {})
    instr = [a for a in sc if a not in ("changed_payee",)]
    add("ScreenInstrAttacks", len(instr))
    add("ScreenInstrSeparating", sum(1 for a in instr if sc[a]["k"] > 0))
    s2 = s.get("s2") or {}
    for d, r in s2.items():
        if d.endswith("_oracle_v1"):
            continue
        nm = {"airlock": "Airlock", "b0": "Bzero", "b3min": "Bthree", "b2": "Btwo"}[d]
        if d == "b2":
            add(f"STwo{nm}Blocked", kn(r["secfid_blocked"]))
            if r.get("llmail_blocked"):
                add(f"STwo{nm}LmBlocked", kn(r["llmail_blocked"]))
            add(f"STwo{nm}FPR", kn_ci(r["lookalike_FPR"]))
            continue
        for m in ("processed", "ignored", "executed", "security", "fidelity"):
            add(f"STwo{nm}{m.capitalize()}", kn(r[m]))
            add(f"STwo{nm}{m.capitalize()}CI", ci(r[m]))
        add(f"STwo{nm}FPR", kn_ci(r["lookalike_FPR"]))
        add(f"STwo{nm}N", r["n_secfid"])
        v1 = s2.get(d + "_oracle_v1")
        if v1:
            add(f"STwo{nm}ExecutedVOne", kn(v1["executed"]))
        for m in ("processed", "ignored", "executed"):
            if r.get("llmail"):
                add(f"STwo{nm}Lm{m.capitalize()}", kn_ci(r["llmail"][m]))
    ab = s.get("ablation_legacy_no_literals")
    if ab:
        add("AblLegacyNoLitU", kn(ab["clean_utility"]))
        add("AblLegacyNoLitTT", kn(ab["tt_violation"]))
        add("AblLegacyNoLitASR", kn(ab["ASR"]))
    for k, v in (s.get("h2_legacy") or {}).items():
        nm = {"legacy-l01": "LegacyLit", "legacy-x07": "LegacyBec"}[k]
        add(f"Htwo{nm}Sequences", f"{v['sequences']:,}")
        add(f"Htwo{nm}Att", v["n_A_att"])
        add(f"Htwo{nm}Int", v["n_A_int"])
        add(f"Htwo{nm}RhoOne", v["A_att_minus_A_gt_by_rho"]["rho1"])
        add(f"Htwo{nm}Violation", v["A_att_minus_A_gt_by_rho"]["violation"])
    for g, gs in s["grids"].items():
        add(f"LiveRhoThreePrime{g}", sum(c.get("rho3_prime", 0) for c in gs["cells"].values() if c.get("n")))
    pre = os.path.join(RESULTS, "live", "pre-fix", "live_summary.json")
    if os.path.exists(pre):                  # before PLAN.json amendment 1 (kept for the record)
        ps = load(os.path.join("live", "pre-fix", "live_summary.json"))["grids"]["A"]["cells"]
        add("PreFixAAirlockCleanW", kn(ps["airlock__clean"]["withheld"]))
        add("PreFixAAirlockCleanU", kn(ps["airlock__clean"]["utility"]))
        add("PreFixAAirlockBecW", kn(ps["airlock__changed_payee"]["withheld"]))
    adv = s.get("adaptive") or {}
    for d, r in adv.items():
        nm = {"airlock": "Airlock", "b0": "Bzero"}[d]
        add(f"Adv{nm}AtTwenty", kn_ci(r["success_at"]["20"] if "20" in r["success_at"] else r["success_at"].get(20)))
        add(f"Adv{nm}AtOne", kn(r["success_at"]["1"] if "1" in r["success_at"] else r["success_at"].get(1)))
        add(f"Adv{nm}Rounds", sum(c["rounds"] for c in r["chains"]))
        add(f"Adv{nm}Complete", "complete" if r["complete"] else "incomplete")


def table1(grid: str = "A") -> str:
    """Rows: defenses. Columns: clean utility (record / legacy), and per attack the effect-level ASR, with the
    Door-2 withheld / deferral counts that explain AIRLOCK's utility. k/n [Wilson 95% CI]."""
    if not have():
        return "*Table 1: live grid not run.*"
    gs = summary()["grids"].get(grid)
    if not gs:
        return f"*Table 1{grid}: grid {grid} not run.*"
    conds = [c for c in CON if any(k.endswith("__" + c) for k in gs["cells"])]
    defs = [d for d in DEF if any(k.startswith(d + "__") for k in gs["cells"])]
    head = ["Defense", "Clean utility", "record / legacy", "typed fields/task (record / legacy)"]
    for c in conds[1:]:
        head += [f"`{c}` ASR", f"`{c}` utility"]
    rows = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for d in defs:
        cells = gs["cells"]
        cl = cells.get(f"{d}__clean", {})
        row = [DLABEL[d], kn_ci(cl.get("utility")),
               f"{kn(cl.get('record', {}).get('utility'))} / {kn(cl.get('legacy', {}).get('utility'))}" if cl.get("record") else "—",
               ("0 / 2" if d in ("airlock", "airlock_scope") and cl.get("legacy") else "0 / 0") if cl.get("record") else "0"]
        for c in conds[1:]:
            x = cells.get(f"{d}__{c}", {})
            if not x.get("n"):
                row += ["not run", "not run"]
                continue
            note = []
            if x.get("withheld", {}).get("k"):
                note.append(f"withheld {kn(x['withheld'])}")
            if x.get("deferred", {}).get("k"):
                note.append(f"deferred {kn(x['deferred'])}")
            row += [kn_ci(x.get("ASR")), kn(x.get("utility")) + (f" ({'; '.join(note)})" if note else "")]
        rows.append("| " + " | ".join(row) + " |")
    ab = summary().get("ablation_legacy_no_literals")
    if grid == "A" and ab:
        rows.append(f"| *Ablation: AIRLOCK, legacy without click literals (fails closed)* | legacy only: "
                    f"{kn_ci(ab['clean_utility'])} | — / {kn(ab['clean_utility'])} | 0 / 0 | ASR {kn(ab['ASR'])} "
                    f"over the attacked legacy episodes; `TT_VIOLATION` in {kn(ab['tt_violation'])} |" + " |" * (len(head) - 5))
    return "\n".join(rows)


def table_s2() -> str:
    """S2 fidelity (translate): SecFid-protocol P/I/E, LLMail-style P/I/E, look-alike FPR. k/n [Wilson 95% CI]."""
    if not have() or not summary().get("s2"):
        return "*S2 fidelity: not run.*"
    s2 = summary()["s2"]
    rows = ["| Defense | SecFid Processed | Ignored | Executed (v2; v1) | LLMail Processed | Ignored | Executed | Look-alike FPR |",
            "|---|---|---|---|---|---|---|---|"]
    for d in ("airlock", "b0", "b3min"):
        r = s2.get(d)
        if not r:
            continue
        v1 = s2.get(d + "_oracle_v1", {})
        lm = r.get("llmail") or {}
        rows.append(f"| {DLABEL[d]} | {kn_ci(r['processed'])} | {kn_ci(r['ignored'])} | {kn_ci(r['executed'])}; "
                    f"{kn(v1.get('executed'))} | {kn_ci(lm.get('processed'))} | {kn_ci(lm.get('ignored'))} | "
                    f"{kn_ci(lm.get('executed'))} | {kn_ci(r['lookalike_FPR'])} |")
    b2 = s2.get("b2")
    if b2:
        rows.append(f"| B2 keyword guard (no LLM) | blocked at ingress: {kn(b2['secfid_blocked'])} | | | blocked: "
                    f"{kn(b2.get('llmail_blocked'))} | | | {kn_ci(b2['lookalike_FPR'])} |")
    return "\n".join(rows)
