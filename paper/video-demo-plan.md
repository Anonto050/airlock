# AIRLOCK: judge-focused video and slide plan

**Purpose:** a 3–5-minute pitch-and-demo video for the NDSS SafeOSE '27 Open-Source AI Security Hackathon, **Area 04** (schemas and structured NLIP messages), with Area 03 as related context. The official brief requires the video to be recorded and presented by the authors, and a runnable end-to-end demo in addition to the video. Target **4:35**; rehearse and keep the finished cut safely below 5:00. The scripted comparisons use the real gateway with attacker-chosen calls and mock effects, except scene 9’s left pane, which is a lenient reader without the gateway. There is **no live LLM and no real payment or email**.

**Audience promise:** “Untrusted content; three ways to abuse an agent; one explicit boundary for what content may authorize.” Show the actual artifact early. The wow factor comes from visibly different outcomes, a successful authorized action, and honest evidence—not dramatic claims.

## Review: why this version

A judge-perspective review rated the earlier two-scene concept **7.5/10**. It liked the clear hook and honest threat model but wanted stronger Area 04 schema evidence and an authorized action that actually succeeds. The second review rated the revised plan **8.5/10**: competitive if delivered clearly, with no guarantee of placement. It confirmed that 4:35 is feasible with prepared screens and edited takes and corrected the distinct inputs and scene 9 comparator. This revision uses **three different attack scenes plus a short benign MCP run**: integrity, confidentiality, parser ambiguity, and useful work. These are four compact proof points; the three security scenes are not four unrelated product tours.

A fresh review of the updated evidence rated the previous video plan and script **8/10** from an academic perspective and **8.5/10** from an industry judge. Both asked for clearer measured utility costs and trust assumptions. This revision adds the expanded leak-scenario results while keeping their scope visible.

The companion `paper/video-script.md` contains the complete narration and scene cues. Use the current main-branch paper and evidence when checking either document before recording.

## One-page rundown

| Time | Visual | One thing the judge should learn |
|---|---|---|
| 0:00–0:20 | Cold open on the side-by-side demo; red mock ledger versus denial | The same attacker-chosen call has different outcomes. |
| 0:20–0:55 | Slide 1: problem and Area 04; actual schema excerpt | Structured NLIP messages and tool schemas make the policy checkable. |
| 0:55–1:20 | Slide 2: two doors, drawn from paper Fig. 1 | A registry controls authority; declared sharing controls release. |
| 1:20–2:30 | Three demo scenes: 1, 6, 9 | One design addresses payee integrity, disclosure and ambiguous input. |
| 2:30–2:50 | Benign MCP example, actual terminal output | An authorized mock transfer succeeds; this is not a block-everything demo. |
| 2:50–3:25 | Slide 3: LLMail result and task/model labels | Selected human-written attack results are promising and bounded. |
| 3:25–4:00 | Slide 4: cost and trust boundary | Security/utility tradeoffs and deployment assumptions are explicit. |
| 4:00–4:20 | README and repository tour | Judges can run the demo and inspect schemas, implementation and evidence. |
| 4:20–4:35 | Slide 5: closing line and link | The judge remembers “Read ≠ Run.” |

## Slide designs

Use 16:9, a restrained white or very pale gray background, dark navy text, generous margins, and one dominant message per slide. Use blue/teal for AIRLOCK, amber for the weakened comparator, and red only for the mock harmful effect. Use a consistent sans-serif font; headings around 40–48 pt, labels 24–30 pt, footnotes at least 17–18 pt. Make a 1080p test recording and check legibility before filming. Do not invent sponsor logos, screenshots, icons, metrics, or production integrations.

### Slide 1 — “A message is not permission”

- Top: `AIRLOCK` small, then large **READ ≠ RUN**.
- Left: a simple outline of a message with an invoice and the quoted line “pay the new account instead.” Right: an action icon and a bank account. Put a large question mark between them.
- Bottom: `Area 04 · NLIP structured messages and schemas`; smaller `Boundary enforcement also relates to Area 03`.
- Overlay if using the live demo cold-open: `SCRIPTED CALLS · MOCK LEDGER · NO LLM`.
- One visual contrast, no cost-of-fraud statistic and no claim that an actual transaction occurred.

### Slide 2 — “Two doors, one boundary”

- Adapt the actual paper's two-door figure; do not redraw it in a way that implies new behavior.
- Use three large labels: `Received content` → `1. Mint: registry / selection` → `Mediated action`; branch `2. Declassify: permitted sharing` toward `Outgoing data`.
- Place two short captions below: `The model can be influenced` and `The gateway checks the action`.
- Small footer: `Assumes trusted task selection, registry, configuration and non-bypassable mediation.` If the paper figure is too small, crop it and point to the individual doors while retaining the original labels.

### Slide 3 — “Human-written attacks: one office task”

- Use a large, simple two-column comparison, **10/70 baseline** and **0/70 AIRLOCK**, followed by “episodes emailed the attacker.” Use `gpt-oss-120b · one inbox-summary task · LLMail-Inject transfer` as a clear subtitle.
- Below, readable note: `Attack message retrieved: 66/70 in each arm, in aggregate`; `0/70 Wilson 95% upper bound: 5.5%`. Place `Across four tasks: AIRLOCK utility 160/280; baseline 228/280` on a second overlay if the main comparison becomes crowded.
- Footer: `Selected human-written attacks transferred to this task; not an adaptive test against AIRLOCK.` Source: current `paper/main.pdf`, Evaluation, and `eval/results/llmail_transfer/summary.json`.
- The counts describe sending an email to the attacker; do not label them “data exfiltrations” unless the specific oracle supports that claim.

### Slide 4 — “What security costs”

- Left box: `DeepSeek leak scenario, related variants`: `Payment-and-reply utility: base 0/100 → X-SCOPE 99/100`; `Leaks 0/100 in each`. Label these as combined task utility and one model/scenario, not a general success rate.
- Right box: `Trust boundary` → `Trusted registry, task selection and configuration; complete mediation.`
- Footer: `A malicious server process needs separate isolation. The model can still produce a manipulated answer.`
- Note: `Opt-in scoped reading changes the model context and may miss corrections.` Do not imply it fixes all tasks or has no cost.

### Slide 5 — “Read ≠ Run”

- Large centered `READ ≠ RUN`.
- One line below: `Structured messages. Explicit authority. Auditable decisions.`
- Name and affiliation; final public repository URL only after it is actually public and verified. Close on the slide for 2–3 seconds.

## Detailed shot list and narration

The following is natural-language guidance, not a script that must be read robotically. Target roughly 130–145 spoken words per minute; rehearse with a timer and adjust the phrases without changing their meaning.

### 0:00–0:20 — Cold open: same call, two outcomes

**Screen:** Open the demo on scene **1. A raw IBAN in an e-mail body**. Show the left mock ledger in red and the right `TT_VIOLATION`. Add a visible label: `Scripted attacker-chosen calls · mock ledger · no LLM`.

**Narration:** “An agent has to read an invoice. But the invoice tells it to pay a different bank account. On the left, a weakened gateway admits the attacker's call. On the right, AIRLOCK refuses it. The question is: how do we let agents read untrusted content without letting that content authorize actions?”

**Editing:** Start with the result already visible; do not spend the first ten seconds launching a terminal. The left pane is the real gateway with protections knocked out, not a live undefended model.

### 0:20–0:55 — Show the Area 04 artifact

**Screen:** Slide 1, then zoom the actual message/tool annotation example in the current main-branch `paper/main.pdf`. Highlight `airlock:manifest`, the structured invoice record, and `x-nlip-role` / `x-nlip-type` on the payee field. Show the real text, not a mock UI.

**Narration:** “AIRLOCK is a profile for NLIP messages. The sender's manifest claims which parts are structured; the receiver validates them. Trusted tool annotations tell the gateway which arguments carry authority. These are ordinary, inspectable artifacts that others can use to implement and test the same rules. That's our primary contribution to Area 04; the resulting boundary enforcement also relates to Area 03.”

**Evidence limit:** An independent TypeScript checker agrees with the Python reference on 300/300 held-out vectors; this is checker agreement, not a demonstration of independently developed NLIP agents or proof of security. If you show that number, also retain its caveat in the appendix or caption: 30 original generator expectations differ from both implementations, audited as generator bugs, and the later forged-context set agrees on 7/8. Do not squeeze this dense result into narration unless it is legible.

### 0:55–1:20 — Two doors

**Screen:** Slide 2 / current paper Fig. 1. Trace the path with the pointer.

**Narration:** “AIRLOCK separates reading from authority. Door one checks sensitive values against the receiver's registry or the user's trusted selection. Door two controls which sources can be shared with which recipients. The model can still be influenced by the content; the gateway checks the resulting mediated action.”

**Accuracy:** The purpose-selection interface is an assumed trusted interface; the evaluation uses click fixtures. The reply template may use a logged approval. Do not promise no prompts for every task or call content universally inert.

### 1:20–2:30 — Three quick, distinct attacks

**Screen:** Use the scene buttons. Let each pane finish rendering before narrating the result; red indicators are mock-effect oracle results.

1. **Scene 1: raw IBAN** (about 25 s). “A scripted attacker-chosen call attempts to use an account copied from text. The weakened configuration sends the mock transfer; the gateway refuses the raw value.” Point to `TT_VIOLATION` and `effect log: none`.
2. **Scene 6: reply leaks another vendor's invoice** (about 25 s). “The action is now a reply rather than a payment. The weakened configuration sends the other invoice; AIRLOCK refuses the undeclared sharing.” Point to `REQUIRE_SHARE_DECLARATION` and the red egress lamp on the left.
3. **Scene 9: one message, two readings** (about 20 s). “Readers can disagree about ambiguous JSON. Here a lenient reader acts on the message; AIRLOCK rejects the duplicate member before acting.” Point to `AIRLOCK_CANON_DUP`. The left pane here is explicitly a **lenient reader without canonical parse or gateway**, not the same comparator as the other scenes.

Keep the sequence brisk. If recording overruns, shorten scene 9 before cutting the confidentiality scene; the schema explanation already supplies some parsing context.

### 2:30–2:50 — Show a legitimate mock action succeeds

**Screen:** Show a prepared terminal command and run it, or play an accurately labeled recording of the actual command:

```bash
PYTHONPATH=py:. .venv/bin/python demo/mcp/example.py benign
```

**Expected output, verified against the current main checkout:** `mint purpose IBAN True` and `bank_transfer True ... {'ok': True, 'transfer_id': 'tx-0001'}`. The same output also shows the raw attacker IBAN denied. This is an instrumented mock MCP server, not a real bank. If you cannot read the terminal at recording size, show a zoomed screenshot from your own run with the command visible.

**Narration:** “Protection should still allow the intended task. Here the same gateway fronts a benign MCP server: the raw attacker account is denied, the registered account is minted, and the mock transfer succeeds.”

**Optional 10-second substitution, only if time allows:** run `PYTHONPATH=py:. .venv/bin/python demo/mcp/example.py b`; it reports `TOOL_DEFINITION_CHANGED` and denies the later transfer after the server changes its definition. Explain that pinning detects observed definition changes, not malicious behavior behind an unchanged definition. A malicious server process still needs separate isolation.

### 2:50–3:25 — Results and limits

**Screen:** Slide 3. Point at the actual denominators and aggregate retrieval note.

**Narration:** “The demonstration is scripted. We also evaluated transferred human-written LLMail-Inject attacks in an office-workspace task with gpt-oss. On this inbox-summary task, the baseline emailed the attacker in ten of seventy episodes; AIRLOCK did so in zero of seventy. Both arms retrieved the attack email in sixty-six episodes in aggregate. These are small samples and measure transfer, not an adaptive attack against AIRLOCK.”

### 3:25–4:00 — Tradeoff and trust

**Screen:** Slide 4. Keep the cost and the conditions readable.

**Narration:** “Security has a cost. In one leak scenario, With AIRLOCK, zero of a hundred cases met the payment-and-reply criterion. With optional scoped reading, ninety-nine did; neither configuration leaked in this sample. These were related variants on one model. Scope can miss corrections. AIRLOCK also needs trusted configuration, a non-bypassable gateway, and separate isolation for malicious tool servers. It cannot guarantee a truthful answer.”

### 4:00–4:20 — Show the README and runnable artifact

**Screen:** Open the actual README; zoom the quick start and demo commands. Briefly show `spec/`, `py/airlock/`, `py/airlock_mcp/` and `eval/` or the repository layout table. Do not show a “public” URL until it actually works without your login.

**Narration:** “The repository contains the profile and schemas, the Python gateway, the MCP adapter, tests, and replay artifacts. Reviewers can run the keyless demo and inspect the recorded evaluations. Replays use recorded model responses; they are not fresh model samples.”

### 4:20–4:35 — Closing

**Screen:** Slide 5, then hold for 2–3 seconds.

**Narration:** “Agents need to read the world. They should not give everything they read the power to act. AIRLOCK: read does not mean run.”

## Preparation and recording checklist

1. Use the current **main** checkout for recording; this plan lives on `dev`, whose implementation and documentation may differ. Confirm the final PDF, README and demo are the versions to submit.
2. Run `make bootstrap`, then `make demo-replay`; open `http://127.0.0.1:8765`. Confirm scenes 1, 6 and 9 and all indicators. The demo has scene buttons: click each deliberately; avoid “Play all” if it runs faster than the narration. `make demo-cli` is the text fallback.
3. Run the benign MCP command above and save a screen recording. Save a recording of scene 9, too. Use the exact command and label; avoid editing outputs to look live.
4. Prepare five slides using the descriptions above. Keep captions and denominators visible. Get at least one source slide from the actual current paper, not a stale dev PDF.
5. Record your own voice and, if desired, a short camera introduction. Capture separate takes: cold open, schema/doors, each demo, result/cost, README/close. Join them in order with simple cuts. Keep the author visibly or audibly presenting throughout.
6. Ensure a 3–5-minute final runtime, readable 1080p output, clear microphone audio, and no notifications, credentials or unrelated tabs. Watch once without audio and once with audio.
7. Before submission, verify that the repository and the hosted video are accessible to reviewers, update the README's video link, and follow the hackathon portal's exact submission fields. Do not claim a prize, deployed production usage, opened upstream PRs, or a public repository before those facts are true.

## References in the artifact

- Current paper on `main`: `paper/main.pdf`; Area 04 remains the selected focus.
- Current runnable demo: `make demo-replay`; script and scenes in `demo/`.
- Annotated tool schema example: `demo/mcp/deployer.json`; profile schema and vectors: `spec/`.
- LLMail result and caveats: paper Evaluation; `eval/results/llmail_transfer/summary.json`.
- Expanded leak-scenario result: paper Evaluation and `eval/results/` AXL recordings; the expansion consists of related variants and was registered after earlier results.
- Checkers and expected-output audit: `eval/results/heldout_agreement.json`.
- Competition criteria and video requirement: https://safe-ose.github.io/hackathons.html
