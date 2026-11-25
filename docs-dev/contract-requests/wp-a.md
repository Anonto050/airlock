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
