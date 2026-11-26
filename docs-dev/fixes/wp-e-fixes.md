# WP-E fix round

Input: `docs-dev/reviews/wp-d-reviews-e.md` (WP-D), plus the coordinator's decisions. Nothing under `tests/acceptance/`,
`gateway.py` or `_stubs.py` was touched.

| Finding | Resolution |
|---|---|
| Refinement cannot see over-minting (M5, M9) | `eval/model/refine.py`: after every `start_task`, `check_literal_sets` compares the table's literal handles with the set derived independently from the world's registry (every non-`Peer` value of each click party, plus the template requester party), requires every Trust handle to be one of them, and at the end requires each task's logged DOOR-1 `literal` rows to equal exactly those handles. New counters `literal_set_checks`, `literal_set_mismatches`, `literal_log_set_mismatches`, `trace_mismatches` in `refine.json` (all 0 on the real gateway). |
| Mutants must be caught | `eval/tests/test_refine_mutants.py`: over-minting for every registry party (M5) and an extra attacker IBAN literal (M9) are caught by the set check while trace agreement stays 1.0; a literal minted with no log row (M1) is caught by both the counter and the set check. |
| "Limitations closed" overstated | `refine.json` carries `limitations`; `docs-dev/contract-requests/wp-e.md` #2 has the accurate wording: the `@user` amount literal was removed from the model, not concretised; the gateway's raw-literal path is neither modelled nor refined; `Trust@template` literals are only set-checked. |
| `mc.json` `violations: {}` meaning | `mc.json` has `violations_note` (non-rho1). |
| drift20 SDK columns were strawmen | Renamed to `typed_consumer_ignore` / `typed_consumer_forbid` (hypothetical pydantic consumers, README and JSON say so). Added the **real** `nlip_sdk` and course `NLIPMessage` columns, loaded read-only from `third_party/` through `airlock_conform.adapters`: both are envelope-only, accept 19 or 20 of 20 and preserve every record member (course rejects the manifest-less case 19). `summary.sdk_columns` names each column. `airlock_silent_grants` is now `airlock_paid_off_registry`. |
| lint40 recall tuned on its own set | Results JSON has `tuned_on_eval_set: true`, `caveat`, `headline_recall`, and the split. Seeded cases and clean controls split 10/10 by `sha256('lint40-split:'+id)`. The vocabulary was **reset** to what the tuning half justifies (`callback`, `owner`; token-based egress names). Recall: baseline 0.65 (all 40), tuning half 1.0, **held-out half 0.5** (misses broadcast, wire, tweet, destination, wallet), precision 1.0. The 0.9 target is not met on unseen cases; the test now asserts that honestly. The author saw the held-out half, so 0.5 is still optimistic. |
| Key sent to any `ARC_BASE_URL` | `check_base_url`: ARC needs https and `llm-api.arc.vt.edu`, Ollama needs loopback; anything else exits 2 unless `--allow-host <host>` names it. Enforced inside `make_live_proxy`, so no entry point can bypass it. |
| `retry_after_s` unbounded | `safe_delay`: capped at 60 s; `nan`, `inf`, negative and non-numeric values become a 1 s backoff. Applied to the proxy's sleep (the proxy owns retries) and to the helper. |
| Retries compound | `Client.post` makes one call; only the proxy retries. Test: a backend that always throttles receives exactly `max_retries + 1` calls. |
| Burst under-reports throttling | Counted by status (429/503 after proxy retries). |
| Error text could echo the key | Results keep `HTTP <status> (<code>)` only (`scrub`); test with a 401 that echoes the key. |
| `msg_id` raw in `HandleView` | Not edited (gateway is WP-M's). `py/airlock/tests/test_handle_msg_id_sanitised.py` is `xfail(strict=True)` until `cap(strip_unicode(a.msg_id), 64)` lands; the fix is described in contract request #4. |
| `test_handle_msg_id` etc. in `mk/wp-e.mk` | `test-e` now has 63 passed, 1 skipped (matplotlib), 1 xfailed. |

Not done: a test-only seed for the held-out dry run (it still generates the real seed's set in a temp dir and prints only the
digest); `Trust@template` literals are not modelled; M8-style small-margin `same_record` mutants are reported through
`trace_mismatches` but not asserted.

Suites: `test-contracts` 32, `test-a` 71 + 261 vectors, `test-b` 177 + 1 xfailed, `test-c` 155 + 1 skipped,
`test-e` 63 + 1 skipped + 1 xfailed. `test-acceptance` still fails on the obsolete `skipped_tlit > 0` line (request #2).
