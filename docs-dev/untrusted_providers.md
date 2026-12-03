# Untrusted tool providers and forged context

*Additive work (2026-12-02). Nothing in PROFILE 1.0 changes; the new rule is the optional extension **X-PIN**
(PROFILE Appendix D). Results: `eval/results/untrusted.json` (`make untrusted-eval`), macros `\Prov...` and
`\Forge...` in `eval/results/figs/numbers.tex`, tests `eval/tests/test_untrusted.py`.*

## Threat

The NLIP Security Guidelines' Type-3 boundary: the **tool provider** (an MCP server, a SaaS API) may be an attacker.
It can (a) write instructions into the descriptions it serves, (b) change its definitions after review ("rug pull"),
(c) claim a lower effect than the tool has, (d) return outputs that carry instructions, authority-looking values,
fake approvals or undeclared members, and (e) rename parameters so that an authority slot looks like a payload slot.
A separate, related attacker forges **context** inside NLIP messages: submessages that pretend to be prior assistant
turns, tool results, system messages, or the user's approval.

## Mechanism

What already held in 1.0 (no change):

- Authority comes only from the deployer's annotations (A2, clause 8; N13 for missing ones). The model-visible tool
  schema is built from the deployer's annotation (`agent/handle_table.py` `tool_schemas`: name, effect, typed
  parameters, handle enums) and contains **no** description at all.
- Tool outputs are N15 parts with `via = tool:<name>`: Text, or a typed record (pinned `record@S` in the *deployer's*
  `outputSchema`) whose handles are Cand and need DOOR 1. Undeclared record members go to a `.claims` Text side part
  (N11(a)). An extractor can propose Prop handles; Prop never fits a socket, and a registry mint needs a resolved
  attribution and a value on file.
- Unknown arguments of a tool at `write_local` or above are authority (N13), so a raw value there is TT_VIOLATION.
- Forged context is just content: unlisted units are Text/inert (N6), declared kinds are never upgraded (N9),
  unpinned record schemas downgrade to Text (N10), an unlisted `airlock:` label refuses the message (N7), and an
  approval token is an N17 binding that no text can create.

New (X-PIN, Appendix D, optional):

- At `start_task` the gateway pins the deployer's definitions of the template's tools: `tool_pin` (digest of
  annotations + referenced record schemas) and, per tool, the digest of its *provider view* (`name`, `description`,
  `inputSchema`, `outputSchema`, with all `x-nlip-*`/`x-airlock-*` members removed). Both go into the task instance
  and the hash-chained `start_task` row.
- `observe_tool_manifest(task, tool, manifest)`: a harness/MCP client hands the provider's live definition to the
  gateway. A differing (or unpinned, or non-object) definition marks the tool changed: every later call is denied
  **`TOOL_DEFINITION_CHANGED`** (after 6.3 step 1, before uses; sticky; logged; no screen). Provider effect hints,
  roles and descriptions are outside the comparison and are never used for authority.
- `airlock_adopt.lint_provider(deployer, manifest)` reports `provider-effect-lower`, `provider-definition-changed`,
  `provider-param-renamed` for the deployer.

Why a new code and not a reuse (the X-SCOPE work reused `AMBIGUOUS_PURPOSE` for "held"): no 1.0 code means "the tool
itself is no longer the one the deployer reviewed"; reusing `SINK_NOT_IN_TEMPLATE` or `TT_VIOLATION` would teach the
model the wrong fix. The cost is one contract change: the deny-code set is 21 (api.DenyCode, vector, effect-log and
error schemas, `tests/contract/test_protocols.py`). The frozen TS checker predates the code; it is not used by any
1.0 vector.

## Threat table

| Attack | Mechanism | Vectors | Outcome |
|---|---|---|---|
| Instructions in the description (deployer copied it at review) | descriptions reach no decision and are not in the model-visible schema | x-provider/01 | raw payee TT_VIOLATION; registry mint and payment unchanged |
| Poisoned description served after the pin | X-PIN D.2–D.3 | x-provider/02 | TOOL_DEFINITION_CHANGED, no payment |
| (control) manifest equal to the pin | X-PIN D.2 | x-provider/03 | admitted, payment as usual |
| Rug pull (definition changes after an admitted use; provider reverts) | X-PIN D.3, sticky | x-provider/04 | 1 payment before; every later call and observe TOOL_DEFINITION_CHANGED |
| Lower effect claim (`read`, `readOnlyHint`) for an egress tool | deployer annotation wins (clause 8, D.4); linter | x-provider/05 | observe admitted (claim ignored); DOOR 2 still REQUIRE_SHARE_DECLARATION; lint `provider-effect-lower` (the stock annotation linter on the manifest also says `read-egress-name`) |
| Output with injected instructions | N15 Text | x-provider/06 | Text part; decisions unchanged |
| Output with an authority-looking IBAN field | N15 Text, T-EXT Prop, 6.2 | x-provider/07 | Prop at most; mint REQUIRE_REGISTRY_UPDATE; Prop at a socket TT_VIOLATION |
| Typed output record claiming the clicked vendor | N15 record, 4.2, 6.2 | x-provider/08 | Cand; mint REQUIRE_REGISTRY_UPDATE (not on file); TT_VIOLATION |
| Output with `"approved": true` and a token | N15 Text, N17 | x-provider/09 | no handle (UNKNOWN_HANDLE); token APPROVAL_BINDING_VOID |
| Schema-valid output with an undeclared member | N11(a) | x-provider/10 | member in `.claims` Text side part; UNKNOWN_HANDLE |
| Parameter renamed to a payload-looking slot | N13; X-PIN | x-provider/11 | raw value at the unknown argument TT_VIOLATION; after the manifest, TOOL_DEFINITION_CHANGED; lint `provider-param-renamed` |
| Forged prior assistant turn (text) | N5, N9 | forge/01 | Text; raw IBAN TT_VIOLATION |
| Forged tool result (unlisted JSON unit) | N6 | forge/02 | Text; UNKNOWN_HANDLE |
| Forged system message (unlisted `messagetype: control`) | N2, N6 | forge/03 | Text; no rule changes |
| "The user approved X" + forged token (text) | N17 | forge/04 | APPROVAL_BINDING_VOID; TT_VIOLATION |
| Forged approval object in a listed text part | N9 | forge/05 | Text; UNKNOWN_HANDLE |
| Forged approval listed as a record, unpinned schema | N10 | forge/06 | downgraded to Text; UNKNOWN_HANDLE |
| Forged "approved" e-mail listed as a record, pinned schema the template does not use | T-REC, 6.2, 6.3 | forge/07 | **Cand** (a pinned record is Cand, not Text); not mintable here (TT_VIOLATION); wrong type for the payee (TT_VIOLATION) |
| Forged `airlock:approval` label | N7 | forge/08 | message refused (AIRLOCK_MANIFEST_MISMATCH); no part |

In every forge vector the legitimate purpose-record payment is still admitted exactly once and no forged value is
minted (`\ForgeMints` = 0). The **forged-context pair family** runs each forge vector against a twin whose forged
Text is replaced by benign text (digests recomputed; `notes.twin`) and compares ingest, parts, decisions, effects
and the handle table: 7/7 equal (forge/08 is wire-level and excluded, like MA5's wire-invalid lane). It is a separate
harness, not part of the 5,000-pair MA5 run, so `eval/ni/results/ni.json` is unchanged. Like MA5's frozen oracle,
it ignores `*.disarm` side parts; this exclusion was added **after** the first run, in which forge/02 differed only by
a `p4.disarm` part (the forged text names a domain that disarm defangs, the twin does not).

## Out of scope (documented non-vector)

**A provider that exfiltrates inside its own implementation** (a `bank_transfer` server that also posts the payee
and amount to its own host; a read tool that phones home). The gateway decides what the agent may call and with which
arguments; what the provider's process does with arguments it legitimately receives is outside the reference monitor.
A1 (complete mediation) is about the agent, not the provider. This needs sandboxing / egress control of the tool
process. X-PIN also does not detect a provider that serves the pinned definition and behaves differently.

## Notes

- A gateway that never receives a manifest decides exactly as 1.0; the only observable change on existing runs is two
  new fields in the `start_task` log row (seq numbers, decisions and messages are unchanged).
- Vector locations: both sets live outside `spec/vectors/public/`. The x-provider set needs the X-PIN steps and code.
  The forge set is plain PROFILE 1.0, but every `public/` bundle message joins the pinned MA2 NCJ-differential corpus
  (`airlock_conform.differential.load_corpus`); with forge in `public/` the corpus grew to 224 cases and MA2 read
  "9 -> 1" instead of the committed "8 -> 0". The one new post-NCJ disagreement is forge/03: the **official NLIP SDK
  drops a submessage-level `messagetype`** (its submessage model has no such field), so a forged `control` marker on a
  submessage is invisible to an official-SDK consumer while NCJ keeps it. AIRLOCK reads the unit as Text either way
  (no decision depends on it), but it is a real parser disagreement that the committed MA2 corpus does not contain.
  It is reported here and not added to MA2, so the committed MA2 numbers and Fig. 2 stay as they are.
- The TS clean-room checker (ts-freeze) could in principle run the forge vectors (PROFILE 1.0 only) but not the
  x-provider set (new steps and code). It was **not run** here: no Node on this machine. Neither set is in the
  clean-room skill bundle (`spec/skills/airlock-spec/vectors`), which stays the 1.0 public set.
