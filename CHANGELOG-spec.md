# Spec and contract changelog

Append-only. WP-M logs contract changes; WP-A logs PROFILE/spec changes (plan §W.1 A3, §W.4).

- contracts-v1 (WP-M, Phase 0): `py/airlock/api.py` = plan §P0.1 verbatim, plus additive items:
  `HandleView.ref` (resolves bundle `h-of:` refs), `Decision.seq` (decision-log row), `AirlockReject`
  (ingest/start refusals), `GatewayConfig` (factory input), `GENESIS_HASH` (log chain start).
  Factories `make_gateway`/`make_tools`/`make_canon_parser` selected by `airlock._impl` (AIRLOCK_IMPL / AIRLOCK_NCJ).
  `spec/contracts/`: vector (+ `where`), cassette, effect-log (decision/effect/sink rows), tool-annotation schemas,
  gateway-api.md. Bundle additions: mint steps in `calls`, `airlock.expect.ingest`, `door_user: refuse`.
  HTTP mirror addition: `GET /v1/tasks/{task}/label`.
- spec-0.9 draft (WP-A): `spec/PROFILE.md` N1–N18 and the closed `where` grammar (P8), deny codes with teaching
  messages; `spec/schemas/airlock/1.0/` manifest, part, handle, task, error, sink-annotations + domain invoice@1,
  invoice@1.1, email@1, report@1; S1 templates (+ ablation); public vectors (ncj, admission, where, registry, share,
  crit, doc, approval, drift); nlipsy corpus imported unchanged; held-out seed hash committed.
- spec (WP-A): N1 adds "non-ASCII envelope member names are refused" (Unicode casefold smuggling, found by A6).
- spec (WP-A) P1 list sockets (`admission/20`), P2 generic registry membership (`admission/21`), P3 counterparties
  alias (`registry/03`), P4 object identity (`admission/22`), P5 open AuthId set (PROFILE 4.4), P6 set-valued
  signatures (PROFILE 6.3), P7 uses-per-call (`admission/23`), P8 bundles + `where` (`where/01-04`), N18 (`doc/01-03`).
- spec (WP-A, Phase 2 fix round): PROFILE N4 worked unit-numbering example (no convention change); 4.2 claims
  resolving to >1 party are unresolved; 5.1 invalid templates start and deny calls; 6.3 plain `Trust` admits only
  DOOR-1 handles, AMBIGUOUS_PURPOSE counts digest-equal parts as a list on every call; 6.4 T-OUT regardless of
  payload value, rate limit per party per UTC day across instances (clock injectable), rate before sticky;
  6.5 `purpose`/`purpose_msg` bound to the purpose via, `via:`/`all` aliases; §9 messages informative.
  Vectors: approval/01 adds a changed-argument step; new registry/04-05, admission/24, doc/04, share/06-07.
- contract (WP-A, authorised once by WP-M, carry at merge): contract example bundle = public admission/01;
  the manifest-less original is `tests/contract/fixtures/stub-bundle.json` (stub mode only); nlipsy contract test
  resolves third_party via `AIRLOCK_THIRD_PARTY` or the absolute path.
- merge M1 (WP-M, 2026-11-25), contract additions after merging WP-A, WP-B, WP-C (details: docs-dev/merge-decisions.md):
  - `api.Decision.result: Any = None` (WP-B R1, WP-C #1) and `api.Gateway.propose(task, part_id, proposals)` (T-EXT; WP-B R3,
    WP-C #2). The real gateway returns `ResultDecision(Decision)`; the stub fills `result` and implements `propose`.
  - stub (`airlock._stubs`): N3 string digests (UTF-8 bytes, WP-A R2) and N4 manifest reading (msg_id, part ids and
    record schema from the manifest; the manifest is not a part; WP-C #8). Tests: `tests/contract/test_stub_semantics.py`.
  - `x-nlip-recipient` added to `spec/contracts/tool-annotation.schema.json` and documented in `gateway-api.md` (WP-A R3);
    `x-airlock-recipient` is a deprecated alias.
  - `gateway-api.md`: the nine `ko_*` knock-out flag names, `no_*` aliases, unknown flag -> `ValueError` (WP-A R5, WP-C #3,
    WP-B R9); the reserved `$approval` argument and `preapprove` (WP-B R4); `HandleView.ref` is unique per message only
    (WP-C #6); effect rows carry delivered payload values (WP-C #7).
  - contract example `vector-bundle.example.json` = public vector `admission/01-pay-invoice-registry` (WP-A R1); the
    manifest-less original is `tests/contract/fixtures/stub-bundle.json`. The 2 contract tests that failed under
    `AIRLOCK_IMPL=real` pass. nlipsy contract test resolves `AIRLOCK_THIRD_PARTY` (WP-A R4).
  - defaults: `AIRLOCK_IMPL` and `AIRLOCK_NCJ` default to `real` (were `stub`); the stubs stay selectable.
  - requirements: `matplotlib==3.11.2` in `requirements/eval.txt` plus its transitive pins in `constraints.txt` (WP-C #5).
  - root `Makefile` forwards `small keyboard mc refine necessity figures replay-roundtrip eval-replay synthetic-cassettes
    s1-data s2-data` to `mk/wp-c.mk` and `ncj-diff` to `mk/wp-a.mk` (WP-C #4).
  - not done: `HandleView.msg_id` (WP-C #6 option; documented instead).

## WP-E (2026-11-26)

- `HandleView.msg_id: str | None = None` (additive, optional, last field): the message a handle was minted from, so drivers
  need no handle-table diff; `None` for click and template literals. Filled by the real gateway and the stub
  (`py/airlock/api.py`, `gateway.py`, `_stubs.py`; test `py/airlock/tests/test_handle_msg_id.py`). Closes the merge decision "HandleView.msg_id not added".

## merge M2 (WP-M, 2026-11-26): after merging WP-D, WP-E, WP-F (details: docs-dev/merge-decisions-2.md)

- root `Makefile`: forwards `test-d test-e test-f`, `ni ni-small ni-mutants fuzz-ncj fuzz-disarm fuzz-report pin-check`
  (WP-D), `smoke-arc pilot-ollama drift20 lint40 heldout-dry heldout` (WP-E), `demo demo-replay demo-cli paper-md` (WP-F);
  `test` now runs `test-d test-e test-f`; `ncj-diff` goes through `mk/wp-f.mk` (clear error when `third_party` is
  missing; WP-F #5). `make figures` still reaches `eval/figures/make_all.py` through `mk/wp-c.mk` (WP-F #1).
- requirements (WP-D #1): `markdown-it-py==4.3.0`, `mistune==3.4.0`, `commonmark==0.9.2`, `linkify-it-py==2.2.0` in
  `requirements/eval.txt`, pinned (with `mdurl==0.1.2`) in `constraints.txt`. matplotlib was already pinned (WP-F #2).
- `tests/acceptance/test_ma4_ma6_model_necessity.py` (WP-E #2): `skipped_tlit == 0`, `tlit_traces > 0`,
  `literal_uses == literal_uses_logged`, literal-set mismatches 0, all six runs incl. `pay_multi*` at agreement 1.0.
- gateway, disarm (C4, WP-D B1): `defang` now breaks the scheme colon, the `//` authority marker (`/[/]`), `www.`, the
  dots of every host-like token (`label(.label)+` with a 2+ letter or `xn--` last label, and IPv4), and a protocol-relative
  `//host`; `<//host>` is an autolink. A reference definition is removed only when the line is a complete CommonMark
  definition. Minted URLs (N14) stay live. 62 disarm reproducers pass; WP-D's xfail marks and
  `known_failing_disarm.txt` are removed. Not a spec change (the rule C4/N14 is unchanged; the implementation met it).
- gateway, `HandleView.msg_id` (WP-E #4): `cap(strip_unicode(msg_id), 64)` in the gateway and the stub; documented in
  `gateway-api.md`. Strict xfail removed.
- PROFILE N1: multi-violation rejection precedence (P0-P4) written down with a worked example. It is NCJ's existing
  order; no input changes between accepted and rejected, only the code of inputs that break several rules (WP-D #4).
- `spec/tools/validate_vectors.py` also validates `eval/fuzz/found/ncj/` (133 vectors; WP-D #5). Total 394, 0 problems.
  Not done: adding them to `airlock_conform.differential.load_corpus` (it would change the pinned MA2 corpus and Fig. 2).
- WP-E #6 (edits in `py/airlock_adopt/`: linter vocabulary, `baseline` flag, `measure.py`): approved, see decisions.
- Untrusted tool providers (2026-12-02; additive): PROFILE **Appendix D, optional extension X-PIN** (pinned tool
  definitions). New deny code `TOOL_DEFINITION_CHANGED` (api.DenyCode, vector/effect-log/error schemas; the contract
  test now expects 21 codes); new decision-row op `observe` and fields `tool_pin`, `tool_digests`, `manifest_digest`;
  additive bundle steps `observe_manifest`, `tool_output`, `propose`. No 1.0 rule, vector or decision changes; a
  gateway that never receives a provider manifest decides exactly as before (the start_task row gains two fields).
  Vectors: `spec/vectors/x-provider/` (11, outside `public/`, so the clean-room skill stays 1.0) and
  `spec/vectors/x-forge/` (8, PROFILE 1.0 only); generator `spec/tools/build_untrusted.py`.
  Linter: `airlock_adopt.lint_provider` (lint() and the lint40 numbers unchanged). Notes: docs-dev/untrusted_providers.md.
