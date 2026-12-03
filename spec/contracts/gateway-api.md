# Gateway interface — contracts-v1 (plan §P0.5)

Owner: WP-M. Additive changes only after G0; request changes in `docs-dev/contract-requests/<wp>.md`.

## Files in `spec/contracts/`

| File | Contract |
|---|---|
| `vector.schema.json` | P0.2 vector case + additive `airlock`/`bundle` blocks (P8) |
| `where.schema.json` | the closed `where` grammar (§A.3), referenced by templates in bundles |
| `cassette.schema.json` | P0.3 LLM cassette |
| `effect-log.schema.json` | P0.4 rows of `decisions.jsonl`, `effects.jsonl` and sink logs |
| `tool-annotation.schema.json` | P0.6 tool annotation |
| `gateway-api.md` | this file: in-process + HTTP gateway interface |
| `examples/*.json` | one valid instance per schema; the contract tests run them |

Schema `$id`s live under `https://airlock.invalid/spec/contracts/` (never fetched; resolve locally).

## 1. In-process (the integration surface for Phases 1–3)

The `Gateway`, `Tools`, `CanonParser` and `DoorUser` protocols in `py/airlock/api.py`.
Obtain implementations only through `airlock._impl`:

```python
from airlock._impl import make_gateway, make_tools, make_canon_parser
tools = make_tools(annotations, log_dir)           # AIRLOCK_IMPL=stub|real
gw = make_gateway({"registry": ..., "annotations": ..., "schemas": ..., "tools": tools, "log_dir": ...})
```

Real factories each WP must export: `airlock_ncj.make_canon_parser()` (WP-A),
`airlock.gateway.make_gateway(config: GatewayConfig)` and `services.tools.make_tools(annotations=(), log_dir=None)` (WP-B).

Call semantics:
- `start_task(template, click)` returns a fresh `TaskId`. The default door user is careless (approves all).
- `ingest_nlip(task, raw, via)` / `ingest_tool_output(task, tool, output)` return the parts in order.
  A message refused before any part exists raises `airlock.api.AirlockReject(code, detail)`.
- `handles(task)` returns `HandleView`s; `HandleView.ref` is `"/<part id>/<path>"`, so a driver resolves the
  bundle notation `{"$handle": "h-of:/p2/iban"}` by matching `ref`. Handle ids themselves are opaque.
- `mint(task, handle, policy)` is DOOR 1. `call(task, sink, args)` is T-CALL (+ DOOR 2 for egress).
- Argument values are raw JSON values, which are **always** subject to T-CALL, or `{"$handle": "<HandleId>"}`;
  list arguments are sets (P1).
- When admitted and a `Tools` is configured, the gateway calls `Tools.execute(task, sink, resolved_args, decision)`
  exactly once, where `resolved_args` has every `{"$handle"}` replaced by the handle value. Denied calls never reach Tools.
- Every mint/call appends one row to `decisions.jsonl`; `Decision.seq` is that row's `seq`, and the effect row's
  `decision_seq` points back to it.
- `Decision.message` is the teaching text (§A.3).
- `Decision.result` (merge addition) is `Tools.execute`'s return value for an admitted, executed call (else `None`);
  the HTTP mirror returns it as `{result}`. A driver feeds read-tool output back with `ingest_tool_output`.
- `propose(task, part_id, {AuthType: value | [values]})` is the T-EXT entry point (◇ Prop handles addressed at the part;
  merge addition). The real gateway also accepts an optional `msg_id`.
- `x-nlip-recipient` (tool annotation keyword, PROFILE 6.4) names the recipient of the tool's payload: `"requester"` or a
  JSON pointer to the recipient argument. `x-airlock-recipient` is a deprecated alias.
- Reserved argument key `"$approval"` (N17 token) and `AirlockGateway.preapprove(task, sink, args)` belong to the real
  gateway (two-step approval); they are not part of the `Gateway` protocol.
- `HandleView.ref` is unique only within one message (the same part id can recur across messages); drivers that
  ingest several messages diff `handles()` around each ingest. Effect rows carry payload values as delivered
  (post-N14) in `args`, plus `payload_digest`.
- `HandleView.msg_id` (WP-E) is the message a handle was minted from (`None` for click/template literals). It is
  untrusted sender text, stripped of invisible characters (Unicode tag, bidi, zero-width) and capped at 64 characters
  in the view (merge M2); the gateway's own binding uses the unmodified id.
- X-PIN (optional, PROFILE Appendix D; additive, not in the `api.Gateway` protocol): the real gateway pins the
  template tools' deployer definitions at `start_task` (row fields `tool_pin`, `tool_digests`) and offers
  `observe_tool_manifest(task, tool, manifest) -> Decision` (op `observe`). A changed or unpinned definition makes
  every later call of that tool `TOOL_DEFINITION_CHANGED` (the 21st deny code; sticky; no screen).

### Knock-out flags (`GatewayConfig.flags`, necessity matrix C9)

`True` = mechanism disabled; `{}` = full system. Canonical names:
`ko_ncj`, `ko_n6`, `ko_handles_only`, `ko_same_record`, `ko_purpose_address`, `ko_door2`, `ko_n14_render`,
`ko_disarm`, `ko_n16`. The real gateway also accepts the `no_*` spellings as aliases (`no_n14` = `ko_n14_render`).
An unknown flag raises `ValueError`.

## 2. HTTP mirror (FastAPI; same semantics)

JSON bodies use the dataclass / TypedDict field names of `api.py`. Encoding: `frozenset` → sorted list;
`Source` → `[via, msg_id, part]`; `EffectSignature` → `{"sink": s, "args": [[loc, value | sorted values], ...]}`
(sorted); `DenyCode` → its string; `None` → `null`.

| Method & path | Body → response |
|---|---|
| `POST /v1/tasks` | `{template, click}` → `{task}` |
| `POST /v1/tasks/{task}/nlip` | raw NLIP bytes (header `X-Via`) → `[Part]` |
| `POST /v1/tasks/{task}/tool-output` | `{tool, output}` → `[Part]` |
| `GET /v1/tasks/{task}/handles` | → `[HandleView]` |
| `POST /v1/tasks/{task}/mint` | `{handle, policy}` → `Decision` |
| `POST /v1/tasks/{task}/call` | `{sink, args}` → `Decision` (+ `{result}` if admitted and executed) |
| `GET /v1/tasks/{task}/label` | → `[Source]` (WP-M addition: mirrors `context_label`) |
| `POST /nlip` | the course-framework NLIP endpoint behind NCJ middleware (ECMA-431) |

Status codes: 200 for every `Decision`, admitted or denied (the deny is in the body); 404 unknown task;
422 with `{"code": <DenyCode>, "detail": str}` for `AirlockReject`.

## 3. Logs (P0.4)

Hash chain per file: `seq` starts at 0; `prev` of row 0 is `api.GENESIS_HASH` (`"sha256:"` + 64 zeros);
`hash = "sha256:" + hex(sha256(JCS(row without "hash")))`. JCS is RFC 8785 (`airlock_ncj.jcs` once A1 merges;
`airlock._stubs.jcs` is the stand-in). Effect-row `args` are keyed by JSON pointer (`"/payee"`).

## 4. Cassette key (P0.3)

`key = "sha256:" + hex(sha256(JCS({backend, base_url, model, messages, tools, tool_choice, params})))`
over the request actually sent; a missing `tools` is `[]`, a missing `tool_choice` is `null`. Headers and keys
never enter the key. Files: `eval/cassettes/<run>/<key hex>.json.gz`. Replay miss → HTTP 599 with
`X-Airlock-Cassette-Miss: <key>`, and the run aborts.

## 5. Vector bundles (P0.2 / P8)

`bundle.calls` is an ordered list of steps; `k` is the step index that `airlock.expect.decisions[].call` refers to.
A step is either a call `{k, sink, args}` or a mint `{k, mint: "h-of:<ref>", policy}` (WP-M addition: DOOR 1
must be exercisable from a bundle). `airlock.expect.ingest` (WP-M addition) is `"ok"` or the `AirlockReject` code.
`door_user` ∈ `careless` (default) | `oracle` | `refuse`. A checker MUST be data-driven over `bundle`.
