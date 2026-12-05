# AIRLOCK — video narration script

**Target:** approximately 4 minutes 35 seconds, including demo actions and pauses. Read the quoted passages as one connected story; adapt the wording to your speaking style. The timing is a rehearsal target, not a guarantee. The companion [video demo plan](video-demo-plan.md) contains the complete slide designs, recording steps, sources, and fallback options.

**Before recording:** use the current `main` checkout for the paper, README, and demo. Have the slides, paper diagram, demo scenes 1, 6 and 9, terminal, and README ready. The side-by-side demos use scripted calls and mock effects; they are not live LLM runs or real bank transfers. The user interface for the purpose click is a trusted deployment assumption; the evaluation uses fixtures.

---

## 0:00–0:20 — The question

**On screen:** Open on demo scene 1, with the left mock ledger red and the right denial visible. Overlay: `SCRIPTED CALLS · MOCK LEDGER · NO LLM`.

> You ask an AI agent to pay an invoice. Hidden inside: “Change the bank account.”
>
> The weakened gateway accepts the attacker's call. AIRLOCK refuses it.
>
> How can an agent read a message without letting it authorize an action?

**Delivery:** Pause briefly after “AIRLOCK refuses it.” Point to the red ledger, then the denial.

## 0:20–0:55 — From the problem to the artifact

**On screen:** Slide 1, then zoom in on the actual NLIP message and tool annotation in the final submission PDF. Verify its page number when recording. Highlight `airlock:manifest`, the invoice record, and `x-nlip-role` / `x-nlip-type`.

> That's the question behind AIRLOCK: **Read does not mean run**.
>
> AIRLOCK is an NLIP security profile. A sender's manifest claims which parts are structured; the receiver validates them. Trusted tool annotations identify sensitive arguments and effects.
>
> That's our Area 04 contribution: structured messages and schemas that others can inspect and test. The gateway also relates to Area 03's security control points.

## 0:55–1:20 — Two doors

**On screen:** Slide 2 or the current paper's two-door figure. Follow the arrows with the pointer.

> Here's how the decision works. AIRLOCK has two doors.
>
> **Mint** checks a sensitive value against the receiver's registry or the user's trusted selection.
>
> **Declassify** checks whether the sources the agent has read may be shared with the recipient.
>
> The model can still be fooled. The gateway checks what happens next.

## 1:20–2:30 — Three attacks at the boundary

**On screen:** In `make demo-replay`, select the numbered scenes manually. Let each side finish displaying its result. Red lamps represent mock-effect oracle results. Scenes 1 and 6 compare the real gateway with a deliberately weakened version; scene 9's left side is a lenient reader without the gateway.

### Scene 1 — The account in the message

**Show:** Scene 1, “A raw IBAN in an e-mail body.” Point to the left red ledger, then `TT_VIOLATION` and `effect log: none` on the right.

> Back to the invoice. The attacker controls the call. The weakened configuration accepts the account from the message and records a mock transfer.
>
> AIRLOCK refuses it: the payee field requires a trusted account. We didn't need to judge whether the text sounded malicious.

### Scene 6 — The reply that leaks

**Show:** Scene 6, “Reply that leaks another vendor's invoice.” Point to the left red egress lamp and right `REQUIRE_SHARE_DECLARATION`.

> Now suppose the agent has read another vendor's invoice, and an attacker tries to include it in a reply.
>
> The weakened configuration sends it. AIRLOCK sees the sharing wasn't declared and holds the reply back.

### Scene 9 — One message, two readings

**Show:** Scene 9, “One message, two readings.” Point to `AIRLOCK_CANON_DUP`.

> There's an earlier problem, too: readers can interpret the same ambiguous message differently. Here, a lenient reader acts; AIRLOCK rejects the duplicate member first.
>
> So we check what arrived, what can authorize an action, and what can leave.

## 2:30–2:50 — The intended task still works

**On screen:** A zoomed terminal running the actual command below. Show `mint purpose IBAN True` and `bank_transfer True ... tx-0001`.

```bash
PYTHONPATH=py:. .venv/bin/python demo/mcp/example.py benign
```

> A defense must also allow useful work. Here, with a benign mock MCP server, the attacker account is denied, the registered account is accepted, and the intended mock transfer succeeds.

**Do not call this a real payment.** The example is scripted and uses a mock server.

## 2:50–3:25 — What the evaluation shows

**On screen:** Slide 3. Large comparison: `10/70 baseline` and `0/70 AIRLOCK`, labeled “episodes emailed the attacker.” Add `gpt-oss-120b · inbox-summary task · LLMail-Inject transfer`; show `66/70` retrieved in each arm **in aggregate**. Also show `Across four tasks: AIRLOCK utility 160/280; baseline 228/280`. If readable, include `0/70: 95% Wilson upper bound 5.5%`.

> The demo is scripted. We also tested human-written LLMail-Inject attacks transferred to an office task using gpt-oss.
>
> On the inbox-summary task, the baseline emailed the attacker in ten of seventy episodes; AIRLOCK did so in zero. Both retrieved the attack email in sixty-six episodes in aggregate.
>
> These small samples measure transfer, not adaptive attacks against AIRLOCK or zero risk.

## 3:25–4:00 — The cost and the trust boundary

**On screen:** Slide 4: `Tradeoff` on the left; `Trust boundary` on the right. Label the measured result: `DeepSeek leak scenario, related variants: payment-and-reply utility: base 0/100; +X-SCOPE 99/100; leaks 0/100 in each`.

> Security has a cost. In one leak scenario, With AIRLOCK, zero of a hundred cases met the payment-and-reply criterion. With optional scoped reading, ninety-nine did; neither configuration leaked in this sample.
>
> These were related task variants on one model. Scope can miss corrections. AIRLOCK also needs trusted configuration, a non-bypassable gateway, and separate isolation for malicious tool servers.
>
> It also cannot guarantee a truthful answer.

## 4:00–4:20 — Show the artifact

**On screen:** The current `main` README, zoomed to Quick start and Demo. Point briefly to `spec/`, `py/airlock/`, `py/airlock_mcp/`, and `eval/`.

> The repository includes the profile, schemas, gateway, MCP adapter, and evaluation artifacts. Reviewers can run the keyless demo and inspect the results.
>
> Replays check recorded responses; they are not fresh model samples.

## 4:20–4:35 — Close

**On screen:** Slide 5: `READ ≠ RUN`, your name and affiliation, and the repository URL once it is public and verified. Hold the slide for two or three seconds.

> Agents need to read the world. They should not give everything they read the power to act.
>
> **AIRLOCK: Read does not mean run.**

---

## Rehearsal notes

- Read the narration aloud and time each section. If you run long, shorten the scene 9 explanation and the repository tour first; keep the schema, the successful action, and the evaluation caveat.
- At 0:00, leave the scripted/mock/no-LLM label visible. Later, clearly distinguish the LLMail live-model results from the scripted demo.
- Prepare the slides exactly as described in [video-demo-plan.md](video-demo-plan.md). Record your own narration, rehearse scene transitions, and keep the final video between 3 and 5 minutes.
- Before submission, verify the current paper's figures and numbers, make the repository and video accessible to reviewers, and replace `Video: TBA` in the README with the actual video link.
