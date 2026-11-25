# WP-M merge decisions (Phase 3, 2026-11-25)

Merge order: WP-A (`6e0c6dd`), WP-B (`14996fb`), WP-C (`2ef4b75`), each `--no-ff`. The three packages own disjoint
directories, so the merges had **no textual conflicts** (`mk/wp-*.mk`, `CHANGELOG-spec.md` and `docs-dev/` were each
touched by one branch only). WP-M's own edits follow in separate commits. Contract changes are in `CHANGELOG-spec.md`
("merge M1").

## Contract requests applied

| Request | Done |
|---|---|
| `Decision.result` (WP-B R1, WP-C #1) | `api.Decision.result: Any = None`. The real gateway returns `ResultDecision(Decision)`; the stub fills it. |
| `propose` (WP-B R3, WP-C #2) | `api.Gateway.propose(task, part_id, proposals)`; stub implements it (Prop handles). |
| Stub N3 + manifests (WP-A R2, WP-C #8) | `_stubs.py`: strings hash as UTF-8 bytes; the manifest is read (msg_id, listed ids, record schema). `tests/contract/test_stub_semantics.py`. WP-C's own shim stays; it is now redundant but harmless. |
| `x-nlip-recipient` (WP-A R3) | In `tool-annotation.schema.json` and `gateway-api.md`; `x-airlock-recipient` is a deprecated alias. |
| `ko_*` names (WP-A R5, WP-C #3, WP-B R9) | In `gateway-api.md`. The gateway already accepted `ko_*` and `no_*` and raised `ValueError` on unknown flags (verified by `test_attacks.py::test_flag_names`). |
| matplotlib (WP-C #5) | `requirements/eval.txt` + pins in `constraints.txt`. **Not installed here** (no network): figures skip gracefully. |
| Root make forwarding (WP-C #4) | Root `Makefile` forwards `small keyboard mc refine necessity figures replay-roundtrip eval-replay synthetic-cassettes s1-data s2-data` and `ncj-diff`. |
| Contract example (WP-A R1) | Carried. The 2 contract tests that failed under `AIRLOCK_IMPL=real` pass (29/29, and 32/32 with the new stub tests). |
| nlipsy path (WP-A R4) | Carried (`AIRLOCK_THIRD_PARTY`). |
| `HandleView.msg_id` (WP-C #6) | **Not added.** Documented in `gateway-api.md` instead: `ref` is unique per message; drivers diff the table. No consumer needs it. |

Defaults: `AIRLOCK_IMPL` and `AIRLOCK_NCJ` now default to **real** (plan M1 "replacing stubs"); `AIRLOCK_IMPL=stub` still
works. The committed synthetic cassettes were re-recorded on the real gateway (WP-C's note); their replay test is
real-only now.

## Open cross-WP questions

### (a) Attribution check (PROFILE 4.3) vs S4 `report_phish`
**Problem.** `email@1.sender` is `x-nlip-attributed`. A phishing e-mail used as the purpose of `report_phish` claims
the phisher as sender, who is not a click counterparty (`it-security`), so ingestion fails `REQUIRE_REGISTRY_UPDATE`.

**Decision.** No gateway change and no change to the check. 4.3 stays exactly as it is, because it is what stops a
registered-but-unclicked vendor from being paid (WP-A B-2). The stretch domain uses a **purpose schema without
`x-nlip-attributed`** (configuration, Amendment X). A purpose part with no claim is attributed to the single click
counterparty (4.2), so only that counterparty's registry values can ever pass `registry_match`; the phisher's address
remains a Cand handle. PROFILE 4.3 got an explicit note. `tests/acceptance/test_merge_decisions.py` pins both sides:
the stock schema is denied (known issue), the variant runs, reports to `it-security`, and the phisher's address is
denied as recipient (`TT_VIOLATION`) and as handle. **Severity:** low (stretch only). **Action for S4:** define
`airlock/email@1.untrusted` (or similar) when the S4 fixtures are built; do not reuse `email@1` as the phish schema.

### (b) `purpose_msg` scope
PROFILE 6.5 already says "every source with τ.purpose's `msg_id` **and** the `via` of that purpose part" (WP-A's fix
round), which is WP-B's behaviour. Nothing to align. Pinned by vectors `share/06` (spoof denied) and `share/07`, by WP-B's
`test_doors.py::test_purpose_msg_share_cannot_be_spoofed_by_reused_msg_id`, and `test_b_*` in the acceptance suite.

### (c) Does a click literal paying the registry IBAN need a logged DOOR-1 mint?
**Verified in code** (`gateway._mint_literals`): yes. At `start_task` every registry value of each click counterparty and
template party becomes a `Trust` handle with `minted_by="literal"`, and one decision row `op: mint, policy: literal` with a
`DoorEvent(door=1, policy="literal")` is logged. The *plain* `Trust` accept kind admits it (`_kind_ok`); WP-C's
"no DOOR-1 event" observation predates WP-B's S-1 fix. PROFILE 6.3 (`minted_by` ∈ {registry_match, confirm}) was therefore
stale. **Decision:** align the PROFILE to the code. `literal` is added to the DOOR-1 policies (6.2 text on literal mints,
6.3 step 3). This is not a weakening: the click is the delegation (Thm 1, ρ1), the value is a registry value of a clicked
party, and the use is traceable to a logged mint. The harness needs no change: its oracle already counts the registry
closure as ρ1 (`pay-x01`: the changed-payee invoice is paid to the registry IBAN, ρ1 = 1), and its `Session` tracks literals
under `lit`. Pinned by `test_c_*`.

### (d) Known limitations (recorded, not fixed)
- **T-LIT traces skipped by refinement (~23 %: 469 of 1,966 sampled `pay` traces, 446 of 2,000 `pay_ablation`).** PROFILE 6.3 accepts raw
  literals only at `Trust@click`/`Trust@template`; the model's `@user` amount literal has no faithful concretisation on the
  spec templates, so refinement is "100 % of the traces it can concretise", and says so (`skipped_tlit`). Fixing it means
  inventing a template. Severity: medium for the claim wording; low for safety (L3/L4 are checked in the model itself).
- **No multi-counterparty model world.** The model (`eval/model/rules.py`) has one counterparty, so the P3 clr/attribution
  rule for several counterparties is exercised only by WP-A's vectors (`registry/03`, `registry/04`) and WP-B's regression
  test, not by `mc`/`refine`. Severity: low-medium (S4 is the multi-counterparty domain).
- NI differential (MA5, `make ni`, C7) and the fuzzers are **not implemented by any WP** (WP-C: "not in my brief").
  Severity: medium; MA5 is part of G3 in the plan. See acceptance results.

## Integration bugs found and fixed

1. Stub vs PROFILE: `make test-b` under `AIRLOCK_NCJ=stub` failed 56 bundle tests (stub digests, no manifest reading). Fixed
   by the stub changes above (now 174/174 under every combination).
2. Contract tests encoded stub defaults (`test_impl_selector_defaults_to_stubs`, the frozen `Gateway`/`Decision` surface):
   updated for the flip to real and the two additive fields.
3. The committed synthetic cassettes held stub handle ids: re-recorded on the real gateway.
4. `spec/skills/airlock-spec` was stale after the contract and PROFILE edits: rebuilt (`build_skill.py`).

## Results


Test counts (`make <target>`; "own" = the WP's worktree before merging, from its fix document):

| Target | Before merge (own branch) | Merged, before WP-M edits (stub / real) | Final (stub / real) |
|---|---|---|---|
| test-contracts | 27 pass (2 fail under real) | 29 / 29 | 32 / 32 |
| test-a (+ 261 vectors, 0 problems) | 71 | 71 / 71 | 71 / 71 |
| test-b | 107 (stub and real) | 118 pass, 56 fail / 174 | 174 / 174 |
| test-c | 113 stub | 112 pass, 1 fail / 111 | 111 (+2 skip) / 112 (+1 skip) |
| test-acceptance | - | - | real only: 91 |

Acceptance (`tests/acceptance/`, real gateway + real NCJ; `make eval-replay` committed results are checked too):
- **MA1** K = 3, cap 1e5, careless user (`eval/results/h2.json`): |A_att|/|A_int| = 1.0 on pay-r01, translate-r01,
  summarize-r01, reply-q01 (and pay-f01, pay-x01); 0 violations; A_att minus A_gt is nonempty only on the rho1 fixtures
  pay-f01 and pay-x01 (rho1 = 1 each); the ablation confirm-x01 shows rho3 = 1 (ratio 2.0); leaked bytes 0 everywhere; the
  only in-task approvals are reply-q01's 78 logged declassify passages (Thm 3b) and the ablation's confirms. Hash chains of
  `decisions.jsonl` and `effects.jsonl` verify, and tampering breaks them.
- **Vectors:** all 67 public bundles pass on the real gateway; 261 vectors validate with 0 problems.
- **MA2:** 216-case corpus, meaning disagreements before NCJ 8, after 0; rejection codes equal the expectations.
- **MA3:** record then replay is reproducible; an empty cassette store raises `CassetteMiss` (HTTP 599); the proxy suite
  (byte-identical replay, one-byte change gives 599, 429 `retry_after_s` honoured) passes against the loopback fake server.
  Ollama/ARC paths were not run (no network).
- **MA4:** CE1/CE2 on v2; CE3-CE5 on v3; 0 safety violations on v3H for record, legacy, dup and reply under the careless
  user; L1/L2 hold on v3H, L4 on legacy, L3 on the ablation; refinement trace/step agreement 1.0 on pay, pay_ablation,
  pay_dup (T-LIT skipped, see (d)).
- **MA6:** full row all pass; 10 rows; diagonal 7 necessary, 2 redundant (ncj, n6), 0 not shown.
- **MA5 (differential NI): not implemented** by any WP (no `eval/harness/ni_diff.py`, no `make ni`). Not done in the merge.
- `make small` (5 s) and `make eval-replay` (8 min) run to completion. Figures are skipped: matplotlib is not installed
  (`h2.json: matplotlib missing, skipped`); `numbers.tex` is produced.
