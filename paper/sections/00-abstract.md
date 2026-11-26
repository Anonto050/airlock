## Abstract (0.15 p)

AI agents now exchange invoices, e-mails and tool results over NLIP, and any of those documents can carry text that
tries to command the receiver. Detection-based defenses lose to adaptive attackers and delete legitimate content. We
instead ask what a document is allowed to *cause*, and the answer is: nothing on its own. AIRLOCK keeps everything
received inert in a chamber, lets authority in through one logged door (*mint*: the receiver's own registry, never a
click on the payee) and lets private data out through one logged door (*declassify*: only what the user declared when
starting the task). **One click, two doors, zero prompts.**

Headline (plan §A.7). With the attacker given the model's hands (every tool call), the set of attainable effects equals
the intended set on every headline template: |A_att| / |A_int| = 1.0 over 367,463 enumerated sequences at K ≤ 3, under a
careless user who approves everything (`h2.json`). Re-enabling run-time confirmation breaks this (ρ3 = 1 on the
changed-payee invoice). Nine knock-outs each re-open their own attack column, or are shown redundant (`necessity.json`).
A bounded model check (743 states, 5 counterexamples to earlier designs) agrees with the gateway on 4,199 / 4,199
replayed traces (`mc.json`, `refine.json`). Parser differentials: 8 of 216 corpus messages read as different messages
across four NLIP readers; after the canonical parse, 0 (`differential.json`). Real-model utility and ASR: TODO (real
runs pending). Artifacts: spec bundle, `airlock-conform`, reference gateway, `make eval-replay`, two-pane demo.
