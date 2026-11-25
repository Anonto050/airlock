# WP-B contract requests (append-only)

WP-B keeps coding against contracts-v1; everything below is implemented as an *extension* on the real
gateway and works without a contract change. WP-M decides whether to promote each item.

## R1. Return the tool result from `Gateway.call` (in-process)
`call()` returns only a `Decision`, so an in-process driver cannot see what an admitted read tool returned.
The HTTP mirror already returns `{result}`. Implemented as `AirlockGateway.last_result(task) -> (result, parts)`.
Request: additive `Decision.result: Any = None` (or a documented `last_result`).

## R2. Tool execution context for effect rows (`label`, `recipient`, `payload_digest`)
`Tools.execute(task, sink, args, decision)` cannot fill the P0.4 effect-row fields `label`, `recipient`,
`payload_digest`: only the gateway knows ℓ(Σ). Implemented as an optional hook: before `execute`, the gateway
calls `tools.bind_context(task=, decision_seq=, label=, recipient=, payload_digest=)` if the Tools has it.
Request: additive optional `meta: Mapping[str, Any]` argument, or document the hook.

## R3. T-EXT entry point
There is no protocol method for extractor proposals (◇ Prop). Implemented as
`AirlockGateway.propose(task, part_id, {AuthType: value | [values]}, msg_id=None) -> [HandleView]`.

## R4. N17 two-step approval
`api.Gateway` has no way to obtain an approval token before executing, so "a changed argument voids the token"
cannot be exercised through `call` alone. Implemented: `AirlockGateway.preapprove(task, sink, args)` returns a
Decision (admitted=False, code REQUIRE_DECLASSIFY, `approval_token` set) after the door user approves; then
`call(task, sink, {**args, "$approval": token})` consumes it once; any change → `APPROVAL_BINDING_VOID`.
Request: document the reserved argument key `"$approval"` in gateway-api.md (or a `call(..., approval=)` kwarg).

## R5. The example bundle vs N6 (manifest-less records)
`spec/contracts/examples/vector-bundle.example.json` has no `airlock:manifest`, yet expects `p2` to be a
`record`. Strict N6 would make it Text. Interpretation implemented: **without a manifest**, a
`structured`/`json` object submessage whose `label` names a pinned schema (`config.schemas`) is a record (N10
local policy); everything else is text/inert; any `airlock:` label without a manifest is
`AIRLOCK_MANIFEST_MISMATCH`. Part ids: no manifest → `p<i+1>` for submessage i; with a manifest → the manifest
ids, and unlisted submessage i → `s<i>`. WP-A's PROFILE should state one of these explicitly.

## R6. Manifest details WP-A must confirm
- `order_digest` = `digest([[idx, label, digest], ...])` in manifest order (checked only when present);
- part `idx` = index into `submessages` (the manifest itself is not a part);
- `crit` understood set = {`do_not_forward`}; `do_not_forward` sources may go only back to their own `via`
  (`AIRLOCK_DO_NOT_FORWARD`), even if a share covers them.
- Pins for `AIRLOCK_DOWNGRADE`: read from registry entries `{"via": [...], "schema_digest": "sha256:…"}`.
  Request: a first-class `GatewayConfig.pins` (or confirm the registry keys).

## R7. Literal handles and accept kinds
T-LIT handles are created at `start_task`: every registry value of each click counterparty (`Trust@click`)
and of `template.counterparties`/`template.requester` (`Trust@template`), `minted_by="literal"`, `addr=None`,
`HandleView.ref=None`. Accept kinds: `Trust` = any Trust; `Cand`; `Trust@click`/`Trust@template` = only those
literals; `purpose` = Cand/Trust whose address is the clicked content address (P4). `Prop`/`Text` never fit.
Mint policy `literal` = membership in the click counterparties' registry values.

## R8. Template validity code
An invalid template (unknown `where` operator, click/template name mismatch) raises
`AirlockReject(TT_VIOLATION, "invalid template: …")` at `start_task`; there is no dedicated deny code.
Unregistered click counterparties → `AirlockReject(REQUIRE_REGISTRY_UPDATE)`.

## R9. Knock-out flag names (`GatewayConfig.flags`, C9 necessity matrix)
`no_ncj, no_n6, no_handles_only, no_same_record, no_purpose_address, no_door2, no_n14, no_disarm, no_n16`
(`True` = mechanism disabled; unknown flags raise). Request: record these names in gateway-api.md so WP-C's
necessity runner and WP-M's MA6 use the same strings.

## R10. Recipient of an egress sink (T-OUT)
Annotation keyword `x-airlock-recipient`: `"requester"` or an argument name. Default: the values of authority
arguments typed `Recipient`/`URL`/`EmailAddress`/`Email`/`Peer`, else `template.requester`. clr(r) uses registry
identities (`party`, `peer:<party>`, `registry:<party>`, the entry's `via` list). Share tokens: sources
`purpose | msg:<id> | via:<via> | * | [via,msg,part]`, to `requester | counterparties | principal | <party/peer/value>`.

## Status after the Phase 2 fix round (2026-11-25)
R5 withdrawn (N6 strict; legacy path behind `flags.legacy_label_records`, off). R6 resolved by PROFILE N4/N11
(unit numbering, `Peer` pins). R7 superseded by PROFILE 6.3 (raw values at `Trust@click`/`Trust@template`; click
literals are logged DOOR-1 mints with refs `/click/<party>/<T>/<i>`). R8 resolved by PROFILE 5.1. R9 replaced by
the `ko_*` names (no_* aliases). R10: `x-nlip-recipient`. R1 implemented as `ResultDecision.result` pending
`api.Decision.result`. See docs-dev/fixes/wp-b-fixes.md.
