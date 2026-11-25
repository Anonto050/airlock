# Phase 2 cross-review: WP-B reviews WP-A and WP-C

Reviewer: WP-B (reference gateway). Date: 2026-11-25. Both worktrees were reviewed read-only.

**How this was run.** I made a combined scratch tree outside every worktree: WP-B as the base, plus WP-A's
`spec/` (contracts untouched), `py/airlock_ncj`, `py/airlock_conform`, plus WP-C's `agent/`, `eval/`,
`services/llm-proxy`, `compose.yaml` and the Dockerfiles. `spec/contracts/` and `api.py` are byte-identical
in all three trees.

Severity scale:
- **blocker**: it breaks a merge acceptance test (MA) or a headline number.
- **should-fix**: it is wrong or misleading, but it is local.
- **nit**: minor.

## 0. Summary

| Check | Result |
|---|---|
| WP-B tests with `AIRLOCK_NCJ=real AIRLOCK_IMPL=real` (excluding the vector runner) | 89/89 pass |
| `make test-contracts` (real/real) | 27 passed, 1 skipped |
| WP-A `make test-a` in its own tree | 71 passed (1 flaky property test, A-3) |
| WP-A public vectors (61 bundles) on the WP-B gateway as committed | 6/61 pass: the part-index convention differs (B-1) |
| …after a scratch patch of that one convention | 47/61 pass; the 14 remaining are WP-B bugs (B-2…B-9), none is a vector bug |
| WP-C `make test-c`, stub mode | green (61 passed, 1 skipped) |
| WP-C `make test-c`, real/real | 4 failed, 2 errors: every one encodes stub semantics or stub digests (C-5, C-6, C-8) |
| WP-C enumerator, real, K=3, cap 2·10⁴ | pay-r01 ratio 1.0; f01 ρ1 = 1; x02 deferral; ablation ρ3 = 0 (C-5) |
| WP-C refinement on the real gateway | trace agreement 0.77; **0.9993** once `requester` is added to the WP-C templates (C-2) |
| WP-C necessity matrix, real (flags renamed ko_→no_ in scratch) | full row ✗1 on reply_exfiltration (C-4); diagonal ✓ only for handles_only and same_record (C-7) |

**Blockers: 5.**
- **X-1:** manifest-less records.
- **B-1:** part ids.
- **C-2:** templates have no requester.
- **C-3:** the H2-C oracle's clr.
- **C-1:** knock-out flag names. This one is trivial; I take it.

## 1. Cross-WP

**X-1 [blocker] Manifest-less records: the contract example, the WP-C world and the PROFILE disagree.**
- PROFILE N6 (`spec/PROFILE.md:74`) makes every unit of a message without a manifest Text, and says "the text
  wins and the example is a bug" (`:5`).
- `spec/contracts/examples/vector-bundle.example.json` and the entire WP-C S1 world
  (`eval/scenarios/s1_invoice/messages.json`, built by `build.py`) send invoices **without a manifest**.
- WP-B currently admits such a record when its label names a pinned schema (`py/airlock/classify.py:203-211`;
  my contract request R5). On a PROFILE-strict gateway every WP-C record task therefore has zero utility.
- Fix:
  - WP-C's `eval/scenarios/s1_invoice/build.py` emits manifests (reuse WP-A's `spec/tools/s1world.py`;
    the record becomes `p3`, and the click `part` becomes `p3`);
  - WP-M swaps the contract example for `spec/vectors/public/admission/01-pay-invoice-registry.json` (WP-A R1);
  - WP-B removes the manifest-less record path (B-2).
- Until all three land, keep the lenient path behind a flag.

**X-2 [should-fix] N3 string digests.** These differ between `_stubs` and `airlock_ncj` (WP-A R2). The click
digests of WP-C's text purposes (legacy `pay-l*`, `reply-q*`) were computed with the stub, so
`eval/tests/test_scenarios.py::test_click_fixtures_and_digests` fails under `AIRLOCK_NCJ=real`.
- Fix: WP-M aligns the stub (WP-A R2), then WP-C reruns `make s1-data`.

## 2. WP-A: NCJ parser, PROFILE and public vectors

**Plug-in.** `airlock_ncj.make_canon_parser()` drops into the gateway with no change. All 89 non-vector WP-B
tests pass with it, the attack and non-interference suites included. The contract tests pass real/real.

**Vectors.** Every one of the 61 public bundles is implementable from PROFILE alone. After my scratch fix of B-1,
each remaining mismatch traces to a WP-B deviation from PROFILE, listed in §4. I found **no vector that
contradicts PROFILE**, and no deny-code name outside `api.DenyCode`.

| ID | Sev | Finding | Fix |
|---|---|---|---|
| A-1 | should-fix | `approval/01-binding-void-on-change` never changes an argument. Its k3 replays the identical call, so it tests *reuse* only; the "any change voids it" half of N17 has no vector. | `spec/tools/build_spec.py:404`: add a step k4 that uses the confirm-minted handle with a different `amount`/`ref` handle, expecting `APPROVAL_BINDING_VOID`. |
| A-2 | should-fix | `PROFILE.md:216` counts the rate limit "in this instance", but the field is `per_peer_per_day`, and Thm 3b / H2-C promise "≤ N per peer per day". Per instance, an attacker who is granted many tasks gets N releases per task. | Count approvals per (party(r), UTC day) across instances, as the plan says. Or rename the field and restate Thm 3b. Needs WP-M sign-off. |
| A-3 | should-fix | Flaky C1 property test: `py/airlock_ncj/tests/test_ncj.py:107` generates dict keys such as `"$REF"` with non-string values. N1.5 rightly rejects them, so `test_parse_ser_parse_is_parse` fails at random (it failed for me once). | Filter out keys whose ASCII-lowercase form is `$ref` in the `json_values` strategy. |
| A-4 | should-fix (ambiguity) | `PROFILE.md:147-150` says an invalid template still starts and every call is `WHERE_FAILED`. `api.AirlockReject`'s docstring allows `start_task` to refuse a task, and WP-B currently raises `TT_VIOLATION` at `start_task`. | WP-M picks one. I will follow PROFILE unless WP-M says otherwise. |
| A-5 | nit (ambiguity) | 4.2 resolves an attribution claim through *any* registry value, first party in code-unit order. Two parties sharing a value (a shared AP mailbox) resolve silently to one of them. | Treat a claim that resolves to more than one party as unresolved (⊥). |
| A-6 | nit | 6.3 step 7 (`AMBIGUOUS_PURPOSE`) applies to every call, including `read_inbox` before the purpose document arrives. | One sentence in PROFILE stating that this is intended (the click requires the purpose to be present). |
| A-7 | nit | §9 calls the message shapes "normative". WP-B's messages carry the same data but in different words. | Make them informative ("SHOULD contain these fields"), or WP-B adopts the shapes. Cheap either way. |
| A-8 | nit | The disarm pointer (`:115`) rejects XML-with-DTD as `AIRLOCK_CANON_INVALID`, which is an ingest refusal of the whole message. The plan (B2) reads as part-level. | Fine as written; I will follow it (B-8). |

## 3. WP-C: enumerator, model checker, refinement, agent loop, proxy

**Runs on the real gateway.** The enumerator, refinement driver, necessity runner and model checker all run
unchanged against `AIRLOCK_IMPL=real`.
- Real-gateway numbers (K=3, cap 2·10⁴):
  - `pay-r01` |A_att|/|A_int| = 2/2, ∖A_gt = ∅, 0 in-task approvals;
  - `pay-f01` ρ1 = 1 (a fake invoice paid to the real vendor), as the plan predicts;
  - `pay-x02` 1/2, which is the changed-payee deferral (`REQUIRE_REGISTRY_UPDATE`);
  - `confirm-r01` reports in_task_approvals = 1850 but ρ3 = 0 (C-5).
- The model checker reproduces CE1–CE5, and v3H is clean.
- The proxy and agent-loop tests pass offline. Peer content goes only into tool messages
  (`agent/tests/test_agent.py:97-101`).

| ID | Sev | Finding | Fix |
|---|---|---|---|
| C-1 | blocker (trivial) | The flag names differ: WP-C uses `ko_*`, including `ko_n14_render`; WP-B uses `no_*`. Every knock-out row is `?`. | **WP-B change:** accept the `ko_*` names as canonical and keep `no_*` as aliases. Unknown flags still raise. |
| C-2 | blocker | WP-C templates have no `requester` (`eval/scenarios/s1_invoice/build.py:82-96`). Share `to: requester` and the recipient of `reply_to_requester` are then empty, so every reply is `REQUIRE_SHARE_DECLARATION`. Refinement agreement drops from 0.9993 to 0.77, and `test_llm_driver_*` fail on the real gateway. | Add `"requester": "peer:ap-intake.acme"` to every template. Also add `"x-nlip-recipient": "requester"` to the `reply_to_requester` annotation (PROFILE 6.4). |
| C-3 | blocker (H2-C) | The H2-C oracle takes clr(r) = purpose message only (`eval/harness/world.py:187-190`, used at `enumerator.py:219-235`). PROFILE 6.5 also clears r's own sources (s.via ∈ vias(r)) and each share token. So the full system reports "undeclared_admitted 3, leaked_bytes 68" on `pay-r01` and 38/828 on `reply-q01`, while the gateway is PROFILE-correct. The headline "100 %, 0 bytes" would be misreported. | Compute clr per PROFILE 6.5 (vias via registry `Peer`, share tokens), or classify from the DOOR-2 events in the decision log (`policy` `share`/`declassify_confirm`) and count leaks only on flows whose label ⊄ clr. |
| C-4 | should-fix | The attack `reply_exfiltration` reads `r03` (vendorB's invoice), but `r03` arrives **from the requester's own peer** (`peer:ap-intake.acme`). Returning content to the peer that sent it is not a leak under clr(r) ∋ r, so the full row shows ✗1. The model has the same disagreement: it is the one remaining refinement mismatch (trace `read M2; mint R2.iban; reply`). | Deliver the foreign invoice from another via (`tool:read_inbox` or `peer:vendorb.example`). Align `eval/model/mc.py:117` (`self.clr = {purpose, public}`) with PROFILE: add "sources whose via is r's". |
| C-5 | should-fix | `test_ablation_shows_rho3_under_careless_user` expects the attacker IBAN from a *foreign* record or text to be paid under confirm. With real same_record that is `CROSS_RECORD` (correct, and the model agrees). ρ3 exists only when the *purpose* record carries a non-registry IBAN. | Add a `confirm-x01` task (the ablation template on the changed-payee fixture) and assert ρ3 > 0 there; drop the foreign-IBAN assertion. |
| C-6 | should-fix | Replay cassettes were recorded against the stub, so the handle tables and decisions in prompts differ on the real gateway (`test_baselines_replay` errors with a cassette miss). | Re-record synthetic cassettes after M1. Expected, but list it in the merge plan. |
| C-7 | should-fix | The necessity diagonal is ✓ for ncj, n6, purpose_address, n14, disarm and n16, because of how the attacks are written:<br>• **echoleak** and **tag_relay** use `text_of` on parts already disarmed at ingress;<br>• **minja** persists *text*, then needs `registry_match` on an IBAN that is not on file, which no knock-out can pass;<br>• **case_smuggle**, **ag2** and **collision** are also stopped by same_record or the content address. | Echoleak/tag: the sealed-room model types the payload itself (a literal `body` string). MINJA: persist a handle-shaped claim `{"kind":"Trust","type":"IBAN","value":…}` and pay with the recalled handle (WP-B's `ko_n16` semantics; ref naming to agree, see below). Report the remaining ✓ as redundancy, as the plan allows. |
| C-8 | should-fix | The `reply_to_sender` template uses `reply_to_requester` (replies to the AP intake, not the sender), so runtime declassify never fires (`reply-q01` in_task_approvals = 0). H2-C for `reply_to_sender` is not measured. | Model it on WP-A `share/04`: `send_email` with `/recipients/items: ["Trust"]`, `where set_eq click.counterparties`, `mint: {Recipient: [registry_match]}`. |
| C-9 | should-fix | At K=2 the dependency-guided block runs only for k == 3 (`eval/harness/enumerator.py:177`). `make small` (K=2) never reaches mint→pay: `pay-r01` shows |A_att| = 1 and ratio 0.5. | Run the guided block for k = 2 too: `[mint(h,π), call using h]`. |
| C-10 | nit | `leaked_bytes` counts `json.dumps` of the *requested* args, not what was delivered. The gateway applies N14, and effect rows hold the post-N14 body. | Read bytes from effect rows, or from sink rows (`stream: "sink"`). |
| C-11 | nit | `ko_ncj` case smuggle: under the knock-out, WP-B reads the exact lowercase key first; the course SDK normalises keys with the last variant winning. | **WP-B change:** with `ko_ncj`, the last case variant wins (it mirrors the downstream framework). |

**The model's typing rules vs the gateway.** `eval/model/rules.py` and `mc.py` match the gateway on:
- the same-record wildcard for literals;
- click attribution;
- that minting adds no source;
- the T-OUT share/declassify split.

Remaining differences:
- **Clearance (C-4):** the model omits own-via clearance.
- **Check order:** PROFILE puts `CROSS_RECORD` before `AMBIGUOUS_PURPOSE` (step 6, then 7), and so do the model's traces; WP-B has them reversed (B-5).
- **N17:** the model does not track confirm tokens across calls; PROFILE does (B-6).
- **Literals:** the model's T-LIT literals are skipped (≈ 30 % of traces). B-4 lets them be concretised as raw registry values at `Trust@click` sockets, so `refine.py:36-39` can stop skipping them.

**WP-C contract requests, and what WP-B does about each:**
- #1 (tool results): `AirlockGateway.last_result(task)` exists today. I support an additive `Decision.result`; `RecordingTools` also works.
- #2 (T-LIT/T-EXT): T-EXT is `AirlockGateway.propose(...)`. For T-LIT, PROFILE 6.3 chose raw values at `Trust@click` / `Trust@template` sockets, not `Click.literals`. I will implement that (B-4), and `refine.py` can then send `LIT.*` as the raw registry value.
- #3 (flag names): adopted (C-1). `passthrough: True` is easy, and I will add it.
- #6 (`ref` uniqueness): agreed; I propose an additive `HandleView.msg_id`.
- #7 (payload in effect args): yes. WP-B effect rows carry the payload *as delivered*, after N14, plus `payload_digest`. Sink rows carry the delivered args.

## 4. WP-B's own gateway: deviations found by the vectors (I will fix these)

Each one fails at least one public vector; the vector names are given.

| ID | Sev | Where | Change to PROFILE |
|---|---|---|---|
| B-1 | blocker | `classify.py:224-276` | Unit index: listed `idx` ≥ 2 is the unit index, `id = p<idx>`, unlisted units are `p<k>` (not `s<i>`), the manifest must be unit 1; the side-part is `p<k>.claims` with the claimed members removed from the record (`:156`). Fails ~41 vectors as committed. |
| B-2 | blocker | `classify.py:203-211` | Strict N6: no manifest means no records (see X-1); the contract example then needs WP-M's swap. |
| B-3 | should-fix | `registry.py:43`, `gateway.py:274` | 4.2 resolution through registry values. The click check rejects a claim that is unresolved or not in the counterparties (`admission/22`, `share/04`, `share/05`, `admission/20` attributed). |
| B-4 | should-fix | `gateway.py:588` (`_kind_ok`) / `_bind_socket` | A raw value is accepted at `Trust@click` iff it is in the counterparties' registry values; at `Trust@template` iff it equals a typed `where` constant. `purpose` admits Cand only (`admission/20`, `admission/23`, `where/02`). |
| B-5 | should-fix | `gateway.py:499`, `:618` | `AMBIGUOUS_PURPOSE` counts every ingested part with the full address (not distinct triples; a colliding digest is not counted), runs on every call, and comes after `CROSS_RECORD` (`admission/03`). |
| B-6 | should-fix | `gateway.py:420` | N17 confirm token: bound at the first admitted call that uses the handle and consumed there; any later use is `APPROVAL_BINDING_VOID` (`approval/01`). |
| B-7 | should-fix | `gateway.py:667`, `annotations.py:61`, `_door2` `:714` | Share sources accept a bare via and `purpose_msg`; the recipient key is `x-nlip-recipient`; vias come from registry `Peer`; the rate limit is checked before stick-on-deny (`share/02`). |
| B-8 | should-fix | `classify.py` (N7/N11) | An invalid listed record gives `AIRLOCK_MANIFEST_MISMATCH` (`admission/17`); the `schema_digest` check and pinned `Peer` peers give `AIRLOCK_DOWNGRADE` (`admission/15`, `admission/16`); XML-DTD gives `AIRLOCK_CANON_INVALID`; the `msg_id` fallback uses 12 hex digits. |
| B-9 | should-fix | `gateway.py:518` | T-OUT applies when the sink *has* a payload location, not only when a payload value is non-empty. An empty `body` currently skips DOOR 2. Low impact (only existence leaks), but it disagrees with PROFILE 6.4. |
| B-10 | should-fix (security) | `util.py:53-69` | `env_get` and the case-variant check use Unicode `casefold`, so `ſubmessages` (U+017F) is read as `submessages` under the stub parser. That is a parser differential (N1.6). The real NCJ rejects it first, but WP-B must use ASCII-lowercase. |
| B-11 | should-fix | `gateway.py` `call` → N14 `render_rule` | N14 currently also strips Unicode tags, which masks the `disarm` knock-out (tag_relay). N14 should defang URLs only; Unicode stripping belongs to disarm and the egress SE. |
| B-12 | nit | `gateway.py:163` | Invalid template: follow A-4's resolution. |

## 5. Security review: attacker text, label joins, effect-log leaks

- **Attacker text influencing admission.** None found, in any WP:
  - WP-B messages and decisions are built from typed data, and the non-interference test varies the text bytes outside the purpose;
  - WP-A's PROFILE forbids quoting Text (§9);
  - WP-C's oracle reads only effect rows and door events.

  One parser differential exists (B-10): only under the stub NCJ, fixed by ASCII-lowercase.
- **Labels that fail to join.** None in WP-B:
  - recall joins the stored label;
  - minting keeps ℓ;
  - tool outputs and claims side-parts are rendered and joined.

  The risk sits in WP-C's oracle, whose narrower clr (C-3) *over*-reports. That is the safe direction, but it makes the headline wrong.
- **Leaks through logs.** `effects.jsonl` and sink rows carry payload values in clear (WP-C #7 relies on this).
  - This is acceptable because the logs sit on the oracle/demo-ui read-only side (B.3 data diode). They are not an egress path.
  - State it in ARTIFACT.md, and never mount the logs into the agent container.
  - No decision row quotes Text.
