# WP-D review of WP-E (branch `wp-e`, tip ef7c907)

Reviewer: WP-D. Method: `git archive wp-e` into a scratch directory outside both trees; nothing committed there.

## Results

| Suite (scratch copy of wp-e) | Result |
|---|---|
| `make -f mk/wp-e.mk test-e` | 39 passed, 1 skipped (matplotlib) |
| `make test-a` / `test-b` / `test-contracts` / `test-c` | 71 / 176 / 32 / 132 (+1 skip): green |
| `tests/acceptance/test_ma4_ma6_model_necessity.py` | **1 failed** (line 66, `skipped_tlit > 0`), exactly as WP-E's request 2 says |

## Does the refinement claim hold? (item 2)

It is not vacuous. I patched `gateway._mint_literals` in the scratch copy and ran `eval.model.refine --traces 300`:

| Mutant | Trace agreement | Logged literal uses | Caught by |
|---|---|---|---|
| M1 literal minted as Trust with no log row | 1.0 | 0 / 793 | only the `literal_uses == literal_uses_logged` counter |
| M2 no literals | 0.70 | 0 / 793 | trace disagreement |
| M3 literal minted as Cand | 0.80 | 793 / 793 | trace disagreement |
| M4 wrong door policy on the row | 1.0 | 0 / 793 | only the logged counter |
| M5 mints literals for every registry party | 1.0 | 793 / 793 | **not caught** |
| M8 `same_record` skipped | 0.997 | 793 / 793 | trace disagreement (small margin) |
| M9 an extra attacker IBAN minted as a click literal | 1.0 | 793 / 793 | **not caught** |

Findings:

1. **should-fix. Refinement cannot see over-minting (M5, M9).**
   - It replays model-reachable traces only, so an extra literal that no trace names is never exercised.
   - M9 is a real escalation, because an attacker IBAN becomes a Trust handle.
   - `eval/model/refine.py:49` and `:67`: after each replay, assert that the set of `literal` mint rows in `decisions.jsonl` equals exactly the registry values of the click counterparties, and that nothing outside it is Trust-literal. This is cheap and closes M5 and M9.
   - M9 may be caught by the MA1 enumerator. I did not run it.
2. **should-fix. M1 and M4 are caught only by the logged-literal counter.** Add a mutant test (M1) to `eval/tests/test_refine_necessity_stats.py` so the counter cannot be silently dropped. It is asserted at line 102 today, but nothing proves it can fail.
3. **should-fix. The wording "both limitations are closed" overstates the change** (`docs-dev/contract-requests/wp-e.md` item 2, `merge-decisions.md` (d)).
   - The original (d) limitation was the user-typed `@user` amount literal, which has no faithful concretisation.
   - WP-E removed that literal from the model (`eval/model/mc.py:75`, `LIT.amount` replaced by click IBAN literals) and renamed what is replayed.
   - The gateway's `@user` raw-literal path (`gateway.py` `_raw_literal`, origin "user") is still neither modelled nor refined.
   - Say "the click-literal path is refined; the `@user` path is not modelled".
4. **nit. `mc.py:283` `rho1()` reclassifies paying another clicked party's registry IBAN as non-violation** in every rule set, including v2. That matches Thm 1 rho1 and is reported as `rho1_states`. State in `mc.json` that `violations: {}` means "no non-rho1 violation".
5. **nit. Template-origin literals (`Trust@template`) are not modelled or refined.**
6. **nit. M8 shows only 0.28 % of traces disagree.** If the refine step is meant to detect a `same_record` break, report the mismatch count, not only agreement 1.0.

## Blocker for the merge

- **blocker (merge order). `make test-acceptance` fails on the integrated branch until WP-M applies request 2** (`tests/acceptance/test_ma4_ma6_model_necessity.py:65-66`). WP-M must apply it in the same merge.
  - Concrete edit: replace the assertion with `skipped_tlit == 0`, `tlit_traces > 0` and `literal_uses == literal_uses_logged`, and add the `pay_multi*` runs to the agreement loop.
  - The `Makefile` forwarding in request 1 is also needed for `make test-e`.

## drift20 (item 3)

- Expectations are hand-written from PROFILE and are not copied from a run (`build.py:5`). The `eval/results/drift20.json` rows match all 20. I read the 20 cases against N6, N7, N10 and N11 and found none obviously wrong. They are still reviewed by one agent, labelled "agent-drafted".
- **should-fix. The "official SDK" and "course SDK" columns are strawmen.**
  - They are pydantic models written in `run_drift.py:_models()` with `extra=ignore` or `extra=forbid`, so "8 silent drops, 6 of security members" follows from the choice of `ignore`.
  - The real `nlip_sdk` types `content` as an opaque value and models no invoice, so it would accept all 20 and drop nothing.
  - The summary keys `official_silent_drops*` and `course_rejects` read as measurements of the SDKs.
  - Rename them to `typed_consumer_ignore` and `typed_consumer_forbid`, and add a README sentence saying this is a hypothetical typed consumer, not `nlip_sdk`.
- **nit.** `airlock_silent_grants` only checks that the payee is a registry IBAN (`run_drift.py` `granted_off_registry`). Case 5 passes because the payment is denied, not because of this check. Fine, but name it "paid off-registry".
- **nit.** The input is a single message with one record, so cross-message drift is not covered.

## lint40 (item 3)

- Recall 1.0 is tuned, and the README says so (`eval/data/lint40/README.md:8`). Evidence that it is overfitted:
  - `py/airlock_adopt/__init__.py:21-26` contains exactly the seeded names: `broadcast`, `tweet`, `wire`, `remit`, `callback`, `destination`, `new_owner`, `wallet`.
  - The baseline measured 0.65 recall before that edit.
  - The set was written by the same agent that wrote the linter.
- **should-fix.** `eval/results/lint40.json` and `measure.py` carry no caveat; only the README does. Add `"tuned_on_eval_set": true` and `"headline_recall": "baseline 0.65"` to the JSON, and quote 0.65 (the untuned figure) in any paper sentence. Do not present 1.0 as a result.
- **nit. WP-E edited `py/airlock_adopt/`, which is WP-B's directory.** It also changed the default `lint` vocabulary for every user, with `baseline` as an opt-in flag. Record this as an approved cross-WP edit, or move the tuned vocabulary behind a flag.
- The test (`test_wp_e_data.py:42`) asserts at least 0.9, not 1.0, which is fine.

## Live scripts (item 3)

No test makes a network call: the upstream is injected (`MockBackend`), and `arc_smoke.main` returns 2 when no key is set. The cassettes do not store headers (`proxy.py:_forward`), and the key is sent only in the proxy's `Authorization` header. Remaining issues:

- **should-fix (security). `eval/live/arc_smoke.py:148`: `ARC_BASE_URL` from the environment redirects the bearer key to any host, including plain http.**
  - Fix: for `--backend arc`, ignore `ARC_BASE_URL` unless the URL starts with `https://` and its host is in an allowlist (`llm-api.arc.vt.edu`), or require `--base-url` plus `--allow-host`.
- **should-fix. `eval/live/common.py:36-72`: `retry_after_s` is unbounded and unvalidated.**
  - A server value of `1e9` makes the client sleep indefinitely; `nan` or `inf` raises in `sleep`; a negative value raises `ValueError`.
  - Fix: `wait = min(max(wait, 0.0), 60.0)` and reject non-finite values (`math.isfinite`).
- **should-fix. Retries compound.** `Client.post` retries 3 times on top of the proxy's own retries, so up to (proxy retries + 1) × 4 upstream calls per request at 10 concurrent against ARC's per-model cap. Drop the client layer or set `max_retries=0` when the proxy retries.
- **nit.**
  - `arc_smoke.py:107`: a burst 429 that carries no `retry_after_s` is not counted as throttled (`n429` counts only `waits`), so `throttled` is under-reported. Count by status.
  - Error bodies (`data[:200]`) go into `arc_smoke.json`. Upstream error text could echo request fragments; scrub to status plus a code.
  - `heldout.py` dry run generates the real held-out set from the real seed in a temp dir on every `test-e`. The content is discarded and only the digest is printed, but it weakens "unseen until ts-freeze". Consider a test-only seed. `--confirm-ts-freeze` is a self-attested flag, not a check.
  - `test_live_scripts.py`: the key-leak test covers only mock results and cassette files, not exception strings. Add a case where upstream returns 401 with the key echoed.

## HandleView.msg_id (item 4)

- No contract break. The field is appended last with default `None`, and old positional construction is tested (`py/airlock/tests/test_handle_msg_id.py`). The stub fills it. The HTTP mirror serialises context labels, not `HandleView.msg_id`; check `gateway-api.md` if the handles endpoint is meant to expose it.
- **should-fix (security). `py/airlock/gateway.py:433` exposes `a.msg_id` raw, with no `strip_unicode` or cap.**
  - msg_id is sender-chosen up to 128 characters (`classify.py:38`).
  - I confirmed in the scratch copy that a message with msg_id `m-evil<tag chars>U+202E…` yields a HandleView whose msg_id has a 123-character tag-and-bidi string. `origin` happens to cut it off at 96 characters, by luck.
  - Today no adapter renders `msg_id`, but `HandleView` is the structure the LLM adapter renders.
  - Fix: `cap(strip_unicode(a.msg_id), 64)` at `gateway.py:433` and the stub equivalent, and add a test with tag and bidi characters in msg_id. Document in `gateway-api.md` that it is untrusted and sanitised.
- It adds no new information beyond `origin`, which already contains msg_id.

## What WP-D checked and found fine

- The WP-E data files validate against the vector schema (`test_wp_e_data.py`).
- The model's click-literal semantics match the gateway: attribution is switched off when there is more than one click counterparty (`gateway.py:406`, `len(t.counterparties) == 1`).
- `eval/results/refine.json` (11,979 traces, 5,238 with literals, 0 skipped) is reproducible from `make -f mk/wp-e.mk`.
