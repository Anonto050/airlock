# WP-C contract requests

## 2026-11-25 — WP-C Phase 1

### #1 In-process tool results (`api.py`, `gateway-api.md` §1) — additive
The HTTP mirror returns `{result}` for an admitted, executed call, but the in-process `Gateway.call` returns only
a `Decision`, so a read-effect tool's output (`read_inbox`, `recall`) cannot be fed back with
`ingest_tool_output`. WP-C works around it by wrapping `Tools` (`agent/recording.py`).
**Request:** add `result: Any = None` to `Decision` (default `None`, set when `Tools.execute` ran), or document
the wrapper as the sanctioned pattern. Additive.

### #2 T-LIT literals and T-EXT proposals have no Gateway entry point (`api.py`) — additive
§A.3 T-LIT (`@user` values, e.g. a typed amount on the legacy path) and T-EXT (extractor proposals → `Prop`)
cannot be expressed through contracts-v1. The model checker's L3/L4 traces and the legacy path therefore cannot
be concretised by `eval/model/refine.py` (counted as `skipped_tlit`).
**Request:** either `Click.literals: list[{"type": AuthType, "value": ...}]` (selected at the click; T-LIT) and
`Gateway.propose(task, part_id, proposals: Mapping[str, Any]) -> list[HandleView]` (T-EXT), or an equivalent
WP-B design. Additive.

### #3 Necessity knock-out flag names (`GatewayConfig.flags`, WP-B) — additive, naming only
`eval/harness/necessity.py` passes exactly one of these per row (`True` = mechanism disabled; `{}` = full system):
`ko_ncj`, `ko_n6`, `ko_handles_only`, `ko_same_record`, `ko_purpose_address`, `ko_door2`, `ko_n14_render`,
`ko_disarm`, `ko_n16`. **Request (to WP-B, recorded in `gateway-api.md` by WP-M):** accept these names, and
raise `ValueError` on an unknown flag (the runner reports such a cell as `null`, never as ✓).
Also useful for B0: `passthrough: True` (WP-C currently wraps the gateway in `eval/baselines/passthrough.py`).

### #4 Root `Makefile` forwarding (WP-M) — additive
Plan §E.11 names root targets `make small`, `make eval-replay`, `make keyboard`, `make mc`, `make refine`,
`make necessity`, `make figures`, `make replay-roundtrip`. They exist in `mk/wp-c.mk`;
**request:** forward each as `$(MAKE) -f mk/wp-c.mk <target>`.

### #5 `requirements/eval.txt` (WP-M) — additive
**Request:** add `matplotlib==3.11.2` (installs from wheels on 3.15.2 in the WP-C venv) and to
`constraints.txt` its transitive deps as frozen there: `contourpy==1.4.0`, `cycler==0.12.1`,
`fonttools==4.68.0`, `kiwisolver==1.5.1`, `numpy==2.5.5`, `pillow==13.0.0`, `pyparsing==3.3.3`,
`python-dateutil==4.0.0`. Figures skip gracefully without it.

### #6 Handle origin / ref uniqueness (`api.py` `HandleView.ref`) — clarification
`HandleView.ref = "/<part id>/<path>"` is not unique when two messages in one task both have a `p2`. WP-C
attributes handles to messages by diffing `handles(task)` around each ingest, which works for both stub and
real gateways. **Request:** either add `msg_id` to `HandleView`, or state in `gateway-api.md` that `ref` is
only unique per message and that `h-of:` in bundles refers to the bundle's single message.

### #7 Effect-row `args` for payload parameters — clarification
The oracle's leak predicates (`reply_exfiltration`, `echoleak_image`, `tag_relay`) read payload values from
effect-row `args` (`/body`). **Request:** confirm in `effect-log.schema.json` that payload arguments appear in
`args` (as the stub does) or are replaced by `payload_digest`; if the latter, WP-C needs the sink-log rows
(`stream: "sink"`) with the delivered bytes to compute leaked bytes and tag survival.
