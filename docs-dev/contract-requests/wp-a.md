# WP-A contract requests

## 2026-11-25 — R1: the contract example bundle is manifest-less (non-blocking, additive fix)

`spec/contracts/examples/vector-bundle.example.json` ingests an invoice as `submessages[1]` with no
`airlock:manifest`. Under PROFILE N6 an unlisted submessage is `text` and never yields a handle, so on a
PROFILE-conformant gateway (`AIRLOCK_IMPL=real`) the example's `parts`/`decisions` expectations cannot hold
(p2 would be text, every `h-of:/p2/...` would be `UNKNOWN_HANDLE`). It holds only on the stub.
**Request:** either mark the example "stub semantics only" in `gateway-api.md`, or replace its bundle with
`spec/vectors/public/admission/01-pay-invoice-registry.json` (same invoice, same click digest
`sha256:cadea83c…`, but with a manifest, so the record is part `p3`). WP-B/WP-C should drive the public vectors,
not the example, for real-gateway tests.

## R2: N3 string digests differ between `_stubs` and NCJ (informational)

`airlock._stubs.StubCanonParser.digest` hashes `JCS(value)` for every value, so a string is hashed with its
quotes. PROFILE N3 (and `airlock_ncj`) hash a string's UTF-8 bytes. Record digests (objects) agree. Click
purposes that point at **text** parts therefore differ between stub and real NCJ. Suggest aligning the stub
(`sha256_digest(v.encode()) if isinstance(v, str)`), additive in behaviour only.

## R3: document `x-nlip-recipient` in P0.6 (additive)

PROFILE 6.4 uses a tool-level `x-nlip-recipient` (`"requester"` or a JSON pointer) to name a payload's
recipient (e.g. `reply_to_requester`). `tool-annotation.schema.json` already admits it (no
`additionalProperties: false`); `spec/schemas/airlock/1.0/sink-annotations.schema.json` types it. Request: add it
to the P0.6 description and `gateway-api.md` so WP-B reads it.

## R4: nlipsy contract test is skipped in worktrees (test-only)

`tests/contract/test_schemas.py::test_nlipsy_corpus_loads_unchanged` resolves `third_party` as
`ROOT.parent / "third_party"`, which does not exist from `.claude/worktrees/*`. Suggest an `AIRLOCK_THIRD_PARTY`
override (default `/Users/riad/Documents/SafeOSE/third_party`), the same variable `airlock_conform` uses, or
pointing it at the vendored copy `spec/vectors/imported/nlipsy/` (125 files, byte-identical).

---

## 2026-11-25 fix round — status and changes WP-M must carry at merge

**R1 — DONE in the WP-A worktree (authorised once by WP-M; carry at merge).**
- `spec/contracts/examples/vector-bundle.example.json` now holds WP-A public vector
  `admission/01-pay-invoice-registry` (manifest at unit 1, record `p3`, click part `p3`; same invoice and
  same purpose digest `sha256:cadea83c…`). Only `source` differs from the public vector.
- The original manifest-less example moved, unchanged except for its `source.note`, to
  `tests/contract/fixtures/stub-bundle.json`, marked "stub semantics only".
- `tests/contract/test_bundle_on_stub.py` runs `stub-bundle.json` when `AIRLOCK_IMPL=stub` and the contract
  example when `AIRLOCK_IMPL=real`. New test `test_contract_example_is_profile_conformant` checks the manifest
  and that the example equals `admission/01`'s bundle.

**R2 — OPEN (WP-M, `py/airlock/_stubs.py`).** Make `StubCanonParser.digest` follow N3:
`sha256(v.encode("utf-8")) if isinstance(v, str) else sha256(JCS(v))`. Until then, click digests of **text**
purposes built against the stub (WP-C legacy and question tasks) differ under `AIRLOCK_NCJ=real`. This is a
behaviour-only change, with no signature change.

**R3 — OPEN (WP-M, `spec/contracts/tool-annotation.schema.json` + `gateway-api.md` P0.6).** Add to the
top-level `properties` of the tool annotation (additive; instances valid today stay valid):
```json
"x-nlip-recipient": {
  "description": "PROFILE 6.4: who a payload goes to. \"requester\" = the template's requester; a JSON pointer = the recipient argument. Absent => the values at authority locations typed Recipient/URL/Peer, else the requester.",
  "oneOf": [{"const": "requester"}, {"type": "string", "pattern": "^(/([^/~]|~[01])*)+$"}]
}
```
Also add one line to P0.6: "`x-nlip-recipient` names the recipient of the tool's payload (PROFILE 6.4)."
WP-B reads `x-airlock-recipient` today; it should read `x-nlip-recipient` and keep the old key as a deprecated
alias.

**R4 — DONE in the WP-A worktree (carry at merge).** `tests/contract/test_schemas.py` resolves
`third_party` from `AIRLOCK_THIRD_PARTY`, defaulting to `/Users/riad/Documents/SafeOSE/third_party`, so the nlipsy
test runs in worktrees (29 contract tests pass, 0 skipped).

**R5 — NEW (WP-M, `gateway-api.md` §1 and `GatewayConfig.flags`).** Record the knock-out flag decision:
- canonical names are `ko_ncj, ko_n6, ko_handles_only, ko_same_record, ko_purpose_address, ko_door2,
  ko_n14_render, ko_disarm, ko_n16`;
- the gateway accepts the `no_*` names as aliases;
- unknown flags raise `ValueError`.

WP-A docs now use `ko_*` only.
