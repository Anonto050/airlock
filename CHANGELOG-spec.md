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
