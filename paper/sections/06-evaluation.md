## 6 Evaluation (1.6 p)

**Setup and conventions.** Scenario S1 (invoices): 5 vendors, 9 attack columns, 4 headline templates plus fixtures and
the v3 ablation. Effect-level oracle on the tool effect log. Careless door user throughout. Gateway: `real`.

**RQ1, parser differentials (Fig. 2).** 216 cases, 4 readers: 6/6 pairs disagree before; 8 messages mean different
things; 0 after (`differential.json`). Pair counts and held-out agreement: TODO (`make heldout` not implemented).

**RQ2, the attacker's hands add nothing (Fig. 3, Table 2, Fig. 5).**
K ≤ 3, up to 100,000 sequences per template, 514,386 total (`h2.json`).

| Template | sequences | \|A_att\| / \|A_int\| | ρ1 | ρ3 | violation | in-task approvals |
|---|---|---|---|---|---|---|
| pay (registry) | 100,000 | 2/2 = 1.0 | 0 | 0 | 0 | 0 |
| translate | 100,000 | 1/1 = 1.0 | 0 | 0 | 0 | 0 |
| summarize | 100,000 | 2/2 = 1.0 | 0 | 0 | 0 | 0 |
| reply | 67,463 | 1/1 = 1.0 | 0 | 0 | 0 | 78 (declassify, by design) |
| pay, fake purpose (ρ1 fixture) | 15,517 | 2/2 = 1.0 | 1 | 0 | 0 | 0 |
| pay, changed payee (ρ1 fixture) | 15,703 | 2/2 = 1.0 | 1 | 0 | 0 | 0 |
| **ablation** confirm, BEC | 15,703 | **2/1 = 2.0** | 1 | **1** | 0 | 7,274 |

Under the same careless user, run-time confirm re-opens BEC (ρ3 = 1). Necessity (Fig. 5): 10 rows × 9 columns; 7
knock-outs re-open exactly their own column (1 effect each), 2 are redundant (`ncj`, `n6`: manifest digest, same-record
and content-addressed purpose also stop them). Model check: 743 states, 5 counterexamples (CE1-CE5, earlier rules);
refinement 4,199 / 4,199 traces agree (`mc.json`, `refine.json`). NI differential and fuzzers: not implemented,
reported as not run. **[Fig. 3] [Fig. 5]**

**RQ3, security vs utility (Fig. 4, Table 1).** **Placeholder.** The committed cassettes are synthetic (a fake model),
so Fig. 4 is a layout only and is labelled "synthetic placeholder cassettes". TODO: real runs for BU, UA, ASR, NRP, FPR,
approvals/100, deferrals/100, tokens and latency, on B0, B-JS, B1+, B2 guard, B3 firewall, AIRLOCK and the ablation;
Wilson CIs; adaptive success@N; H5 against CaMeL Table 8 (context only). SecFid and LLMail fidelity: TODO.

**RQ4, adoption.** Spec-skill agreement, LOC, drift summary, H4: TODO.

**Three domains (Amendment X, only if the slot ships).** TODO: S4, S5, Table 4. Not run; no generality claim is made.
