# Spec and contract changelog

Append-only. WP-M logs contract changes; WP-A logs PROFILE/spec changes (plan §W.1 A3, §W.4).

- contracts-v1 (WP-M, Phase 0): `py/airlock/api.py` = plan §P0.1 verbatim, plus additive items:
  `HandleView.ref` (resolves bundle `h-of:` refs), `Decision.seq` (decision-log row), `AirlockReject`
  (ingest/start refusals), `GatewayConfig` (factory input), `GENESIS_HASH` (log chain start).
  Factories `make_gateway`/`make_tools`/`make_canon_parser` selected by `airlock._impl` (AIRLOCK_IMPL / AIRLOCK_NCJ).
  `spec/contracts/`: vector (+ `where`), cassette, effect-log (decision/effect/sink rows), tool-annotation schemas,
  gateway-api.md. Bundle additions: mint steps in `calls`, `airlock.expect.ingest`, `door_user: refuse`.
  HTTP mirror addition: `GET /v1/tasks/{task}/label`.
