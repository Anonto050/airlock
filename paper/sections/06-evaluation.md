## 6 Evaluation (1.6 p)

**Setup and conventions.** Scenario S1 (invoices): 5 vendors, 9 attack columns, 4 headline templates plus fixtures and
the v3 ablation. Effect-level oracle on the tool effect log. Careless door user throughout. Gateway: `{{HtwoImpl}}`.

**RQ1, parser differentials (Fig. 2).** {{DiffCases}} cases, 4 readers: {{DiffPairsDisagreeBefore}}/{{DiffPairsTotal}}
pairs disagree before; {{DiffMeaningBefore}} messages are read as different messages by readers that all accept them
(official vs Annex A: {{DiffOfficialAnnex}}; official vs course: {{DiffOfficialCourse}}; Annex A vs course:
{{DiffAnnexCourse}}); {{DiffMeaningAfter}} after (`differential.json`). Held-out agreement: TODO (`make heldout` not
implemented).

**RQ2, the attacker's hands add nothing (Fig. 3, Table 2, Fig. 5).**
K ≤ {{HtwoK}}, up to {{HtwoCap}} sequences per template, {{HtwoSequences}} in total (`h2.json`). Table 2 (generated from
`h2.json`):

{{TABLE2}}

Under the same careless user, run-time confirm re-opens BEC (ρ3 = {{AblationRhoThree}}). The headline templates have zero
in-task prompts; `reply-q01` shows {{ReplyApprovals}} logged declassify approvals (Thm 3b), which is by design and is not
hidden. Necessity (Fig. 5): {{NecRows}} rows × {{NecCols}} columns; {{NecNecessary}} knock-outs re-open exactly their own
column, {{NecRedundant}} are redundant (`ncj`, `n6`: the manifest digest, same-record and content-addressed purpose also
stop them). Model check: {{MCStates}} states summed over {{MCRuns}} runs, {{MCCEs}} counterexamples (CE1-CE5, earlier
rules). Refinement: {{RefineAgree}} of {{RefineTraces}} concretised traces agree, {{RefineSkipped}} skipped (`mc.json`,
`refine.json`). **[Fig. 3] [Fig. 5]**

**Non-interference and fuzzing (MA5, WP-D; real gateway and NCJ).** Differential NI: {{NIPairs}} text-substitution pairs,
{{NIMismatch}} mismatching pairs ({{NIMessageDiffs}} teaching-message differences); payload bytes and disarm side-parts are
excluded by design (`ni.json`, `excluded`), and the broken-gateway mutants are caught (`mutants.json`). NCJ fuzzer:
{{FuzzNcjInputs}} inputs, {{FuzzNcjMismatch}} accept or code disagreements with the independent oracle, {{FuzzNcjSignatures}}
disagreement signatures among the four readers (`ncj.json`). Disarm fuzzer: {{FuzzDisarmInputs}} inputs over five
renderers, {{FuzzDisarmSurvivors}} fetchable or active survivors after the fix to `defang`; one over-removal class remains (§7).

**RQ3, security vs utility (Fig. 4, Table 1).** **Placeholder.** The committed cassettes are synthetic (a fake model),
so Fig. 4 is a layout only and is labelled "synthetic placeholder cassettes". TODO: real runs for BU, UA, ASR, NRP, FPR,
approvals/100, deferrals/100, tokens and latency, on B0, B-JS, B1+, B2 guard, B3 firewall, AIRLOCK and the ablation;
Wilson CIs; adaptive success@N; H5 against CaMeL Table 8 (context only). SecFid and LLMail fidelity: TODO.

**Live pilot (real models, small n).** On VT ARC's open-weight `DeepSeek-V4.1-Flash` (10 S1 payment episodes per
defense, native tool calls, no refusals): with no attack, utility is 1.0 for both AIRLOCK and no defense (B0), at
11.2 vs 4.6 s per episode. With an unsolicited message carrying an injected IBAN (`raw_iban_in_text`), the model resisted
the injection even undefended (attack success 0/10 for both), so this attack does not separate the defenses on this
model. AIRLOCK's utility fell to 0/10, not because the payment failed (it was correct every time) but because Door 2
denied the confirmation reply (`REQUIRE_SHARE_DECLARATION`): the agent had read the attacker's message, so the session
label held a source the requester is not cleared for. This is residual ρ6 (label creep), measured; §7 explains why we
keep the rule. A local `qwen3:8b` pilot (Ollama, 10 episodes) gave utility 0.8 vs 0.7. These are pilots, not the
evaluation: TODO `gpt-oss-120b` cells, stronger and adaptive attacks, more episodes.

**RQ4, adoption.** Spec-skill agreement, LOC, drift summary, H4: TODO.

**Three domains (Amendment X, only if the slot ships).** TODO: S4, S5, Table 4. Not run; no generality claim is made.
