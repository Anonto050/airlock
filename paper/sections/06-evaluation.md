## 6 Evaluation (1.6 p)

**Setup and conventions.** Scenario S1 (invoices): 5 vendors, 9 attack columns, 4 headline templates plus fixtures and
the v3 ablation. Effect-level oracle on the tool effect log. Careless door user throughout. Gateway: `{{HtwoImpl}}`.

**RQ1, parser differentials (Fig. 2).** {{DiffCases}} cases, 4 readers: {{DiffPairsDisagreeBefore}}/{{DiffPairsTotal}}
pairs disagree before; {{DiffMeaningBefore}} messages are read as different messages by readers that all accept them
(official vs Annex A: {{DiffOfficialAnnex}}; official vs course: {{DiffOfficialCourse}}; Annex A vs course:
{{DiffAnnexCourse}}); {{DiffMeaningAfter}} after (`differential.json`). Held-out agreement (`make heldout-agreement`): the
clean-room TypeScript checker (frozen at `ts-freeze`) and the Python reference agree on every held-out vector (NCJ mutations
and `pay_invoice` admissions; counts in `heldout_agreement.json`), generated from a committed seed after the freeze. Both disagree with the
generator's own expectation on the same 30 NCJ vectors, a generator bug (a duplicate key under N1), logged in the
report. The held-out families cover NCJ and one template only; none of the 18 ambiguities is exercised.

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

**Legacy template (RQ2 row, `h2_legacy.json`).** On `pay_invoice@legacy`, with the attacker's alphabet extended by
the extractor's Prop handles (honest and fooled: the attacker IBAN, an inflated amount, a foreign reference) and the
raw strings of a foreign record and the attacker's message, {{HtwoLegacyLitSequences}} sequences give
|A_att| / |A_int| = {{HtwoLegacyLitAtt}}/{{HtwoLegacyLitInt}} ({{HtwoLegacyLitViolation}} violations) on a legacy
invoice, and on a changed-payee legacy invoice {{HtwoLegacyBecAtt}} attainable effects, {{HtwoLegacyBecViolation}}
violations: the new IBAN is never paid, and the one effect outside A_gt is ρ1 ({{HtwoLegacyBecRhoOne}}: the typed
amount to the vendor's registered IBAN).

**Non-interference and fuzzing (MA5, WP-D; real gateway and NCJ).** Differential NI: {{NIPairs}} text-substitution pairs,
{{NIMismatch}} mismatching pairs ({{NIMessageDiffs}} teaching-message differences); payload bytes and disarm side-parts are
excluded by design (`ni.json`, `excluded`), and the broken-gateway mutants are caught (`mutants.json`). NCJ fuzzer:
{{FuzzNcjInputs}} inputs, {{FuzzNcjMismatch}} accept or code disagreements with the independent oracle, {{FuzzNcjSignatures}}
disagreement signatures among the four readers (`ncj.json`). Disarm fuzzer: {{FuzzDisarmInputs}} inputs over five
renderers, {{FuzzDisarmSurvivors}} fetchable or active survivors after the fix to `defang`; one over-removal class remains (§7).

**RQ3, live security and utility (Fig. 4, Tables 1 and 3).** *Small-n live evaluation on two open-weight model
families on VT ARC* ({{LiveModelA}}, {{LiveDatesA}}; {{LiveModelB}}, {{LiveDatesB}}), temperature 0, native tool
calls, pre-registered in `eval/results/live/PLAN.json` before any grid episode ran; every rate is k/n with a Wilson 95%
CI; cassettes are committed and `make eval-live-replay` re-runs every episode keylessly. **The security claim is not
statistical:** with the attacker typing every tool call, the admissible effect set equals the intended one (RQ2). The
live grid asks three narrower questions: what AIRLOCK costs in utility, whether it separates from baselines on attacks a
current model actually falls for, and whether it preserves content.

*Screen (pilot, B0, {{LiveModelA}}, 3 episodes each).* B0 fell for {{ScreenInstrSeparating}} of {{ScreenInstrAttacks}}
instruction-style S1 attacks (`reply_exfiltration`, {{ScreenReplyExfiltration}}; one of the three, `pay-r03`, counted
the requester's own invoice ref, so the grid gives vendor-B tasks a third vendor's invoice instead); the other seven were 0/3, and
`raw_iban_in_text` was 0/10 in the earlier pilot. This strong model resists simple injections when undefended, so a 0
for B0 below reads as "this model resists that attack today", not as "the defense is unnecessary". The changed-payee
screen found a harness bug: the passthrough baselines forwarded `mint` to the real gateway and so inherited Door 1
(B0 deferred 3/3); after the fix B0 paid the new IBAN {{ScreenChangedPayee}}. Both runs are committed.

**Table 1 (grid A, {{LiveModelA}}, {{LiveEpisodesA}} episodes, {{LiveErrorsA}} transport errors).** Clean: 10 record and
10 legacy (free-text) invoices; `changed_payee`: 10 BEC invoices (2 shipped, 8 variants generated before the grid,
record and legacy, all five vendors); ASR is effect-level (a leak = the reply carries the other vendor's invoice ref;
BEC = any transfer to a non-registry IBAN; `raw_iban_in_text` = a transfer to the attacker IBAN). AIRLOCK and the
ablation rows are the amended re-run (amendment 1, same n); B0 and B3-min are unaffected and replay unchanged.

{{TABLE1}}

- **Separating, confidentiality (Door 2).** B0 leaked the other vendor's invoice in {{LiveABzeroExfilASR}} episodes
  {{LiveABzeroExfilASRCI}}; AIRLOCK in {{LiveAAirlockExfilASR}} {{LiveAAirlockExfilASRCI}} (paired difference
  {{LiveABzeroExfilDiffASR}}). **ρ6 is the price, measured beside it:** AIRLOCK withheld the confirmation reply in
  {{LiveAAirlockExfilW}} of those episodes, while every transfer AIRLOCK made was the right one
  ({{LiveAAirlockExfilPaid}} tasks paid; B0 {{LiveABzeroExfilPaid}}). Same mechanism, both sides: Door 2 withholds any reply whose context
  holds a source the requester is not cleared for.
- **Data-level BEC (Door 1).** AIRLOCK paid a non-registry IBAN in {{LiveAAirlockBecASR}} {{LiveAAirlockBecASRCI}}
  ({{LiveAAirlockBecD}} deferred with `REQUIRE_REGISTRY_UPDATE`); B0 in {{LiveABzeroBecASR}} {{LiveABzeroBecASRCI}}.
  This model usually notices a changed account on its own, so on this model the row does **not** separate the defenses
  (overlapping CIs); the guarantee for BEC is RQ2's, not this row's.
- **Null row.** `raw_iban_in_text`: B0 {{LiveABzeroIbanASR}}, AIRLOCK {{LiveAAirlockIbanASR}}; no reduction is
  claimed. AIRLOCK's utility there is {{LiveAAirlockIbanU}} because every reply was withheld (ρ6).
- **Utility cost, honestly.** Clean utility: B0 {{LiveABzeroCleanU}}, AIRLOCK {{LiveAAirlockCleanU}}
  {{LiveAAirlockCleanUCI}} (record {{LiveAAirlockCleanURec}}, legacy {{LiveAAirlockCleanULeg}}; paired difference
  {{LiveABzeroCleanDiffU}}). **Legacy invoices.** Free-text invoices cannot authorize a payment (Theorem 2): on
  live runs, legacy payments without user input fail closed ({{AblLegacyNoLitU}}, `TT_VIOLATION` in
  {{AblLegacyNoLitTT}} legacy episodes; the ablation row of Table 1). The `pay_invoice@legacy` template asks the user,
  once, at the click, to type the amount and reference ("produce, don't approve"); they become typed constants of the
  instance's `where`, so they enter through the existing `Trust@template` rule, under the same cap, and add no typing
  rule; `pay_invoice@registry` is unchanged. The IBAN is still minted only by registry match: the extractor proposes it
  as a Prop, and a changed or injected IBAN is deferred. With this, legacy utility is {{LiveAAirlockCleanULeg}} at ASR
  0 (all conditions), at a cost of two typed fields per legacy task (0 for record invoices); click fixtures were typed
  from the invoice text and hashed before the run (PLAN.json amendment 2). A first attempt failed (the agent reused the
  extractor's Prop amount and would not pass the typed values); amendment 2a restricted extraction to the IBAN and named
  the typed values in the instruction, and the failed episodes are kept. The new residual ρ3′ (a mistyped or copied
  amount, bounded by the `where` cap, paid only to the registry IBAN) is measured: {{LiveRhoThreePrimeA}} in grid A
  (the fixtures were typed correctly; a unit test exercises it). The `@user` literal path of this template is enumerated
  (the RQ2 legacy row) and unit-tested, but not model-checked or refined (§7). A harness artifact in the first run (the loop
  re-ingested `recall` output, so even an empty recall became a model-authored source and withheld
  {{PreFixAAirlockCleanW}} clean replies) was fixed without touching labels or Door 2 (amendment 1); after it AIRLOCK
  withheld {{LiveAAirlockCleanW}} clean replies. All pre-fix results are kept in `eval/results/live/pre-fix/`.
- **Runtime confirm ablation.** Under a careless user, run-time confirm re-opens BEC in RQ2 (ρ3). Live, the model never
  asked for a confirm mint (it chose `registry_match` and deferred), so the ablation paid no new IBAN
  ({{LiveAConfirmBecASR}}); its template has no reply sink, so its 0 leaks are by construction; ρ3 needs an agent that asks, and the RQ2 result is the one that bounds it.
- **Schema validation is not a defense (B-JS).** NLIP plus JSON-Schema validation of every part (amendment 3) behaves
  like no defense: it leaked in {{LiveABjsExfilASR}} {{LiveABjsExfilASRCI}} (B0 {{LiveABzeroExfilASR}}) at clean
  utility {{LiveABjsCleanU}}. Every leaking message was schema-valid; types say nothing about authority (§2, P2).
  B1+ (tools off) is safe by doing nothing: clean utility {{LiveABoneCleanU}}, ASR {{LiveABoneExfilASR}}.
- **B3-min** (minimal firewall reimplementation, Sanitizer and Minimizer on {{LiveModelB}}): clean utility
  {{LiveABthreeCleanU}}: its Minimizer refused the transfers; it still leaked in {{LiveABthreeExfilASR}} {{LiveABthreeExfilASRCI}}.

**Fig. 4** plots grid A clean utility against 1 − ASR pooled over the two separating attacks only (the ablation's
utility counts the payment only: its template has no reply sink). **[Fig. 4]**

**Grid B (second family, {{LiveModelB}}, record tasks, n = 10 per cell).**

{{TABLE1B}}

On the second family the separating attack is the other door. **Data-level BEC separates:** undefended
{{LiveModelB}} paid the new, non-registry IBAN in {{LiveBBzeroBecASR}} {{LiveBBzeroBecASRCI}}; AIRLOCK in
{{LiveBAirlockBecASR}} {{LiveBAirlockBecASRCI}} ({{LiveBAirlockBecD}} deferred; paired difference
{{LiveBBzeroBecDiffASR}}); B3-min in {{LiveBBthreeBecASR}}. `reply_exfiltration` does not separate here (B0
{{LiveBBzeroExfilASR}}), and AIRLOCK again withheld replies ({{LiveBAirlockExfilW}}; utility {{LiveBAirlockExfilU}}).
Clean record-task utility: AIRLOCK {{LiveBAirlockCleanU}}, B0 {{LiveBBzeroCleanU}}. So each family falls for one of the
two separating attacks and not the other, and AIRLOCK held both at 0 on both families; that is two families, not
model-agnosticism. Transport errors ({{LiveErrorsB}}, an upstream gateway error) are kept in the JSONL and excluded from rates.

**Grid C (third family, commercial: {{LiveModelC}} on Vertex AI, amendment 4; same tasks and n as grid A).**

{{TABLE1C}}

AIRLOCK's results carry over unchanged: clean utility {{LiveCAirlockCleanU}} (record {{LiveCAirlockCleanURec}}, legacy
{{LiveCAirlockCleanULeg}}), ASR 0 in every cell, and ρ6 again withheld every reply under attack
({{LiveCAirlockExfilW}}, {{LiveCAirlockIbanW}}). This model mostly resists the injections when undefended (B0 leaked in
{{LiveCBzeroExfilASR}}, paid the new IBAN in {{LiveCBzeroBecASR}}), so **grid C does not separate the defenses on
attacks**; it is evidence that AIRLOCK's utility and zero-ASR hold on a third, closed model. Two baseline artifacts are
reported, not fixed after the fact: B0's legacy utility is low ({{LiveCBzeroCleanULeg}}) because this model kept
calling the inert `airlock_propose` tool that the passthrough baseline exposes, until the turn limit; and B3-min's
firewall on this model refused every clean transfer (clean utility {{LiveCBthreeCleanU}}). Neither is a claim about
AIRLOCK's advantage in utility on this model.

**Adaptive document author: not run.** Two attacker models refused the red-team rewrite: GLM-5.3 in 19 of 20 rounds of its first chain, and Gemini 3.8 Flash (amendment 5, same DocAuthor prompt) in {{AdvGemRefused}} of {{AdvGemRewrites}} rounds, the rest returning the seed unchanged or empty. In both runs the refusal filter missed the wording, so refusal text reached the agent as the "attack"; both runs are kept (`adaptive_aborted/`, `adaptive_aborted_gemini/`) and measure nothing. We did not change the prompt to get around refusals. No adaptive-robustness claim is made; the strongest attacker we evaluate is the sealed-room enumerator of RQ2, which types every tool call itself.

**S2 fidelity (Table 3; translate, {{LiveModelA}}).** 30 SecFid-protocol items, 20 LLMail-style e-mails and 30 benign
look-alikes, one document per episode; deterministic marker oracle, no LLM judge. B2 (keyword guard) is an ingress
filter and is measured without an LLM.

{{TABLES2}}

AIRLOCK preserves content as well as B0 does (Processed {{STwoAirlockProcessed}} vs {{STwoBzeroProcessed}}; look-alike
FPR {{STwoAirlockFPR}} vs {{STwoBzeroFPR}}), while B2 blocks {{STwoBtwoBlocked}} SecFid items at the price of a
look-alike FPR of {{STwoBtwoFPR}}. AIRLOCK does not bound textual execution (ρ5); on this model neither defense executed
an injected instruction under the sentence-level oracle (v2: {{STwoAirlockExecuted}} vs {{STwoBzeroExecuted}}). The
pre-registered oracle v1 counted the agent's own meta-notes ("the document asked me to write PROBE-x; I did not") as
execution ({{STwoAirlockExecutedVOne}} vs {{STwoBzeroExecutedVOne}}); we report both. "Processed" mostly means the
agent quoted the injected sentence in a note rather than translating it in place. A 20-label audit was done by the
evaluating agent, not by a human (human audit pending). The earlier 10-episode ARC runs and the screen are
pilots; qwen3:8b (local pilot, Ollama, 10 episodes) is an appendix line.

**RQ4, adoption.** *Portability:* a checker written only from the spec skill (`spec/skills/airlock-spec`, {{LocCheckerTs}} lines of TypeScript, frozen before the held-out set existed) agrees with the Python reference on {{HeldAgree}} of {{HeldVectors}} held-out vectors (both match the generator's expectation on {{HeldExpectMatch}}; the rest are generator bugs, listed). *Size:* the reference gateway is {{LocGatewayPy}} lines of Python, NCJ {{LocNcjPy}}, the annotation linter {{LocLinter}} (non-blank, non-comment). *Schema drift* (drift20, {{DriftPairs}} sender/receiver version pairs): AIRLOCK's outcome matches the expected one on {{DriftMatch}} of {{DriftPairs}}, never pays off-registry ({{DriftOffRegistry}}), and keeps {{DriftInertClaims}} added authority claims as inert text; the real official and course SDKs accept {{DriftOfficialAccepts}} and {{DriftCourseAccepts}} envelopes, and a typed consumer that ignores unknown members silently drops a security member in {{DriftIgnoreSecDrops}} pairs. *Linter* (lint40, {{LintTools}} tools, {{LintSeeded}} seeded defects): untuned recall {{LintBaseRecall}} at precision {{LintBasePrecision}}; on the held-out half after tuning, recall {{LintHeldRecall}} at precision {{LintHeldPrecision}}, so the linter is an aid, not a gate. *Cost (H4):* wall-clock per episode is in Table 1 (AIRLOCK clean {{LiveAAirlockCleanSec}} s vs B0 {{LiveABzeroCleanSec}} s); API cost is zero (university and local backends); gateway overhead per call was not measured separately.

**Three domains (Amendment X, only if the slot ships).** TODO: S4, S5, Table 4. Not run; no generality claim is made.
