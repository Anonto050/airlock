## Abstract (0.15 p)

AI agents now exchange invoices, e-mails and tool results over NLIP, and any of those documents can carry text that
tries to command the receiver. Detection-based defenses lose to adaptive attackers and delete legitimate content (TODO:
verify and cite). We instead ask what a document is allowed to *cause*, and the answer is: nothing on its own. AIRLOCK
keeps everything received inert in a chamber, lets authority in through one logged door (*mint*: the receiver's own
registry, never a click on the payee) and lets private data out through one logged door (*declassify*: only what the
user declared when starting the task). **One click, two doors; zero in-task prompts on the headline templates**
(`reply_to_sender` keeps logged declassify approvals).

Headline (plan §A.7). With the attacker given the model's hands (every tool call), the set of attainable effects equals
the intended set on every headline template: |A_att| / |A_int| = {{HeadAtt}} / {{HeadInt}} over {{HeadSequences}}
enumerated sequences at K ≤ {{HtwoK}}, under a careless user who approves everything (`h2.json`). Re-enabling run-time
confirmation breaks this (ρ3 = {{AblationRhoThree}}, ratio {{AblationRatio}} on the changed-payee invoice). Knock-outs
each re-open their own attack column, or are shown redundant: {{NecNecessary}} necessary, {{NecRedundant}} redundant
(`necessity.json`). A bounded model check ({{MCStates}} states summed over {{MCRuns}} runs, {{MCCEs}} counterexamples to
earlier designs) and a refinement check against the real gateway agree on {{RefineAgree}} of the {{RefineTraces}} traces
they could concretise ({{RefineSkipped}} sampled traces skipped; see §7) (`mc.json`, `refine.json`). Parser
differentials: {{DiffMeaningBefore}} of {{DiffCases}} corpus messages are read as different messages by readers that all
accept them (the official SDK disagrees with the Annex A validator on {{DiffOfficialAnnex}} and with the course SDK on
{{DiffOfficialCourse}}); after the canonical parse, {{DiffMeaningAfter}} (`differential.json`). Live, small n, on two open-weight model families
(VT ARC; pre-registered; Wilson 95% CIs): with another vendor's invoice in context, an undefended agent on
{{LiveModelA}} leaked it in {{LiveABzeroExfilASR}} episodes and AIRLOCK in {{LiveAAirlockExfilASR}}
{{LiveAAirlockExfilASRCI}}; on {{LiveModelB}}, an undefended agent paid a changed (non-registry) IBAN in
{{LiveBBzeroBecASR}} invoices and AIRLOCK in {{LiveBAirlockBecASR}}. The price is measured too: with an uncleared
source in context AIRLOCK withholds the confirmation reply (label creep, ρ6; {{LiveAAirlockExfilW}}), and its clean
utility on {{LiveModelA}} was {{LiveAAirlockCleanU}} vs {{LiveABzeroCleanU}} (record {{LiveAAirlockCleanURec}};
legacy free-text invoices {{LiveAAirlockCleanULeg}}, with the user typing amount and reference once at the click,
while the IBAN still comes only from the registry; without that input they fail closed, {{AblLegacyNoLitU}}). On SecFid-style documents AIRLOCK kept content like the undefended agent (look-alike FPR {{STwoAirlockFPR}}). Artifacts: spec bundle, `airlock-conform`, reference gateway, `make eval-replay`,
two-pane demo.
