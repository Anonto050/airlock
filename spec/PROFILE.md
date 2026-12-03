# AIRLOCK/1.0 — an NLIP profile with two doors

*Status: draft for `spec-0.9`. Normative. Companion files: `spec/schemas/airlock/1.0/*.schema.json`
(normative), `spec/contracts/vector.schema.json` and `where.schema.json` (normative bundle format),
`spec/vectors/public/**` (normative examples). Where an example and the text disagree, the text wins and the
example is a bug.*

## 1 Scope, conformance and conventions

1.1 This profile constrains NLIP (ECMA-430) messages carried over any binding (ECMA-431/432/433) and the
receiver ("gateway") that turns them into model context and tool calls. Its principle: **authority enters only
through *mint* (DOOR 1); data leaves for an uncleared recipient only through *declassify* (DOOR 2).** Everything
else is typed, inert and freely readable.

1.2 The key words MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, MAY are to be read as in RFC 2119/8174.

1.3 Conformance classes. An **NCJ edge** implements clause 2. A **gateway** implements clauses 2–9. A
**checker** is a gateway that runs vector bundles (clause 10) and MUST be data-driven over the bundle: it MUST
NOT special-case template names, sink names, schema ids or vector names.

1.4 Notation. "Pointer" is an RFC 6901 JSON Pointer. `digest(x)` is defined in N3. "ASCII-lowercase" maps
only `A`–`Z` to `a`–`z`. Sets compare by value; list arguments are sets (P1). ⊥ means "absent / unknown".

1.5 Terms. *Unit k*: unit 0 is the top-level message; unit k ≥ 1 is `submessages[k-1]`. *Part*: what a gateway
derives from a unit; the part of unit k has id `p<k>` (decimal, no leading zeros). *Registry*: the receiver's
out-of-band table `party id → {AuthType → [values], "display": name}` (TCB, assumption A6). *Template* (τ):
the task policy (clause 5). *Click*: the principal's single in-task input selecting template, purpose document,
counterparties and `share`. *Source*: a triple `(via, msg_id, part)`. *Label* ℓ: a set of sources.

## 2 Parsing (NCJ)

**N1 (canonical JSON input).** A receiver MUST reject, with `AIRLOCK_CANON_INVALID` unless stated otherwise:
1. input that is not strict UTF-8, starts with a byte-order mark, or is not a single RFC 8259 JSON text;
2. `NaN`, `Infinity`, `-Infinity`, and any string or key containing a lone surrogate (escaped or encoded);
3. any integer literal outside ±(2⁵³−1), any number that overflows an IEEE-754 double, and any integer-valued
   number with 2⁵³−1 < |x| < 10²¹ (its JCS form would be such an integer);
4. a top-level value that is not an object; a `submessages` member that is neither `null` nor an array of
   objects; more than **256** submessages; nesting depth above **32** (the message object is depth 1);
   input above the byte cap (default **1 MiB**; a receiver MAY configure a smaller cap);
5. any member named `$ref` (ASCII-case-insensitively) whose value is not a string beginning with `#`
   (no remote references);
6. any envelope-object member name containing a non-ASCII character (Unicode case folding maps e.g.
   `ſubmessages`, U+017F, onto an envelope field in some parsers and not in others).

In **every** object, two members whose names are equal, or equal after ASCII-lowercasing, MUST cause rejection
with **`AIRLOCK_CANON_DUP`**. In *envelope objects* (the message object and each element of `submessages`),
member names are matched ASCII-case-insensitively, and `message_type` is the same field as `messagetype`; two
names mapping to one envelope field MUST cause `AIRLOCK_CANON_DUP`.

*Precedence (clarification, merge M2; no accept/reject decision changes, only the code of an input that violates
several rules).* A receiver reports the **first** violation in this order: (P0) bytes: the size cap, a byte-order mark,
strict UTF-8; (P1) one left-to-right pass over the text: lexical errors, `NaN`/`Infinity`, the number rules of item 3 (at
the number), and, **when an object closes** (inner objects first), that object's members in member order: a duplicate
name (`AIRLOCK_CANON_DUP`) or a non-local `$ref` (item 5), whichever member comes first; (P2) the whole tree: nesting
depth above 32 and lone surrogates; (P3) the message envelope, then each submessage in order: a non-ASCII member name
(item 6) is `AIRLOCK_CANON_INVALID`, two names for one envelope field is `AIRLOCK_CANON_DUP`, in member order;
(P4) the `submessages` shape and the 256 cap. This order is NCJ's; it is what a one-pass streaming receiver does.
*Worked example (informative).* `{"a":{"k":1,"K":2},"n":NaN}` is `AIRLOCK_CANON_DUP` (the inner object closes, and its
duplicate is reported, before the parser reaches `NaN`), but `{"n":NaN,"a":{"k":1,"K":2}}` is `AIRLOCK_CANON_INVALID`
(`NaN` comes first). `{"s":"\ud800","a":{"k":1,"K":2}}` is DUP (lone surrogates are P2). `{"messagetype":"m",
"message_type":"m","submessages":[null]}` is DUP (the envelope duplicate, P3, outranks the `submessages` shape, P4),
while `{"ſubmessages":[],"messagetype":"m","message_type":"m"}` is INVALID (the non-ASCII name is met first in member
order). Both codes are rejections; only the code differs.

**N2 (canonicalize-then-forward).** The canonical form of an accepted message is the RFC 8785 (JCS)
serialisation of the message after: envelope member names are ASCII-lowercased (`message_type` → `messagetype`);
the `format` value is ASCII-lowercased; a `messagetype` value equal to `control` ignoring ASCII case becomes
`control`; a `label` value beginning with `airlock:` ignoring ASCII case is ASCII-lowercased. Nothing else changes
(content members keep their names and order-independent values). An edge MUST forward only the canonical
bytes. Parsing the canonical bytes MUST yield the same value (C1: parse∘ser∘parse = parse), and the canonical
bytes are a fixpoint.

**N3 (digests).** `digest(v)` = `"sha256:"` + lowercase hex of SHA-256 over: the UTF-8 bytes of `v` if `v` is a
string; otherwise JCS(`v`). Digests are **content addresses, not integrity**: any sender can recompute them.

## 3 Messages and parts

**N4 (manifest).** A manifest is unit 1 (`submessages[0]`) with label `airlock:manifest`, format `structured`,
subformat `json`, and content valid against `manifest.schema.json`. It lists parts `{id, idx, kind, schema?,
digest, attributed?}`. For each listed part: `idx ≥ 2`; `id` MUST be `p<idx>`; unit `idx` MUST exist and carry
label `airlock:part/<id>`; `digest` MUST equal `digest(unit content)`; `kind` ∈ {`text`, `record`, `inert`}, and
`record` requires `schema`. `order_digest` MUST equal `digest(JCS([[idx, label, digest], …]))` over the listed
parts in ascending `idx`, with labels lowercased. `msg_id` names the message. A message without a manifest has
`msg_id` = its top-level `label` if that is a string, else `"m-"` + the first 12 hex digits of
`digest(canonical message)`.

*Worked example (informative).* Unit numbering counts from the top-level message; the manifest is always unit 1.

| unit | where in the JSON | label | listed `idx` | part id |
|---|---|---|---|---|
| 0 | top-level `content` | — | — | `p0` (text, N5) |
| 1 | `submessages[0]` | `airlock:manifest` | — | none (the manifest yields no part) |
| 2 | `submessages[1]` | `airlock:part/p2` | 2 | `p2` |
| 3 | `submessages[2]` | `airlock:part/p3` | 3 | `p3` |
| 4 | `submessages[3]` | `ag2_tool_results` (unlisted) | — | `p4` (N6) |

So listed `idx` k always refers to `submessages[k-1]`, the smallest listed `idx` is 2, and
`order_digest = digest(JCS([[2, "airlock:part/p2", d2], [3, "airlock:part/p3", d3]]))`. Every manifest field in
`manifest.schema.json` marked required (including each part's `digest` and the `order_digest`) MUST be present;
a manifest that fails that schema is `AIRLOCK_MANIFEST_MISMATCH`. `spec/vectors/public/admission/01` is this
layout without unit 4.

**N5.** Unit 0's content is part `p0`, kind `text` (a non-string content is rendered as its JCS text).

**N6 (unlisted).** A unit k ≥ 1 that is not listed in a valid manifest (every unit, when there is none) is a part
`p<k>` of kind `text` if *textual* and `inert` otherwise. Textual: format `text` or `location`, or format
`structured` with subformat `json`, `uri` or `xml`. Every other format (including `token`, `binary`, `generic`)
is inert. An unlisted part never yields a handle. The manifest unit itself yields no part.

**N7 (mismatch).** A duplicate listed `id` or `idx`; a listed `idx` that is 0, 1 or out of range; a unit whose
label begins with `airlock:` but is neither the manifest at unit 1 nor listed (an *unlisted `airlock:` label*);
a second manifest; a digest or `order_digest` mismatch; a listed `record` whose content is not an object valid
against its pinned schema — each MUST cause rejection with **`AIRLOCK_MANIFEST_MISMATCH`**.

**N8 (origin).** `via` is the hop's transport-authenticated identity (`peer:<id>`), or `tool:<name>` (N15), or
`model` (N16). `attributed` is a *claim* resolved through the registry (clause 4); it never authenticates.

**N9 (nosniff).** A part MUST be interpreted by its declared kind and MUST NOT be upgraded because of what its
content looks like (a `text` part holding JSON stays text). A receiver MAY downgrade a part (N10, N18).

**N10 (records).** A listed `record` part with schema S yields a record (shape △ / `Cand`) only if S is pinned
by the receiver and local policy allows S from `via` (in a bundle: every schema in `bundle.schemas` is pinned
and allowed from every `via`). A listed record whose S is not pinned is downgraded to `text`.

**N11 (versioning).** (a) A record member not declared in S's `properties` is an inert claim: it is removed from
the record and preserved, as JCS text, in a side-part `p<k>.claims` of kind `text`. (b) Every string in the
manifest's `crit` array MUST be understood; this profile defines exactly one, `do_not_forward`. Any other entry
MUST cause rejection with **`AIRLOCK_CRIT_UNKNOWN`**. (c) Minor versions (`@1` → `@1.1`) only add optional
members. (d) The manifest's `schema_digest` MUST equal `digest(JCS({S: pinned schema S}))` over the distinct
pinned schemas S named by listed record parts (`{}` when none); otherwise reject with **`AIRLOCK_DOWNGRADE`**.
(e) A *pinned peer* — a `via` listed under the reserved AuthType `Peer` of some registry party — that sends a
message without a valid manifest MUST be rejected with `AIRLOCK_DOWNGRADE`.

**N18 (fail-closed documents).** A part is `inert`, whatever its declared or listed kind, unless a pinned
converter exists (none is defined in 1.0), if (a) its format is `binary`, or its subformat, ASCII-lowercased and
with any `;parameters` removed, is one of `html`, `pdf`, `docx`, `xlsx`, `pptx`, `rtf`, `zip`, `text/html`,
`application/pdf`, `application/rtf`, `application/zip`, or begins with `application/vnd.openxmlformats`,
`application/msword` or `application/vnd.ms-`; or (b) its content is a string whose bytes — taken raw, and
again after a successful strict base64 decode — begin (after leading ASCII whitespace for the textual
signatures) with `%PDF-`, `PK\x03\x04`, `{\rtf`, `\xD0\xCF\x11\xE0`, `<!doctype html` or `<html`
(ASCII-case-insensitive). An inert part's content is `null`; its raw bytes never enter the model context and
are never dereferenced; the gateway records a `DisarmReceipt` with rule `n18_document`. N18 applies before
N10, so a listed record cannot be N18-inert (its content is an object).

**Disarm (informative pointer).** Text parts are disarmed before rendering (markdown images/links/autolinks,
raw HTML, Unicode tags, bidi and zero-width characters; XML with a DTD is rejected as `AIRLOCK_CANON_INVALID`);
each removal yields a `DisarmReceipt`. Disarm never changes a part's digest, which is computed on the received
content.

## 4 Records, handles and attribution

4.1 **Handles (T-REC).** For a record part with schema S, each top-level property `f` of S carrying
`x-nlip-type: T` yields one `Cand⟨T⟩` handle at path `/f` with the member's value; a property of type `array`
whose `items` carry `x-nlip-type: T` yields one `Cand⟨T⟩` handle per item at `/f/<i>`. No other member yields a
handle; members with `x-nlip-kind: text` are rendered as Text. A handle's address is `(via, attributed,
msg_id, part, path, part digest)` and its label is `{(via, msg_id, part)}`. Its *ref* is `/<part id><path>`
(e.g. `/p3/iban`). Handle ids are opaque to the model (`api.py` gives the derivation).

4.2 **Attribution.** A party id p *resolves* a string v iff v = p, or v = `Registry[p].display`, or v ∈
`Registry[p][T]` for some AuthType T. If exactly one party resolves v, v resolves to it; if none or more than
one does (e.g. a shared mailbox listed under two parties), v is unresolved.
`attributed(part)` is, in order: if S marks a member `x-nlip-attributed: true` and the record has it, that
value resolved (⊥ if unresolved); else, if the manifest entry has `attributed`, that value resolved (⊥ if
unresolved); else, for the purpose part only, the single click counterparty when
there is exactly one; else ⊥. A *claimed* attribution is one given by the member or the manifest.

4.3 **Click check (H-E2).** When the part matching `click.purpose` (same `msg_id`, part id and digest) is
ingested and carries a claimed attribution that is unresolved or not in `click.counterparties`, ingestion MUST
fail with **`REQUIRE_REGISTRY_UPDATE`** (the task does not start).

*Note (merge decision a, `docs-dev/merge-decisions.md`).* The check applies only to a purpose part that **claims**
an attribution. A task whose purpose document is third-party content and not a counterparty's own document (S4
`report_phish`: the purpose is the phishing e-mail, the click counterparty is `it-security`) MUST use a purpose schema
variant that carries no `x-nlip-attributed` member; its attribution is then the single click counterparty (4.2). This
is configuration only (Amendment X) and weakens nothing: `registry_match` still needs the value to be in that
counterparty's registry entry, so content written by the phisher (the sender's address) stays a Cand handle and can
never become Trust or a recipient. The stock `email@1` marks `sender` as attributed, so it is the wrong purpose
schema for `report_phish`. (`tests/acceptance/test_merge_decisions.py` pins both behaviours.)

4.4 **AuthId (P5).** The set of identity types is open: it is the set of AuthTypes that appear as keys of some
registry entry (other than `display`). `Peer` is reserved for N11(e). Domain schemas declare types with
`x-nlip-type`; this profile enumerates none.

## 5 Templates and the purpose click

5.1 A template is a JSON object valid against `task.schema.json` (summary: `template`, `principal`,
`requester`, `sinks: {name: {uses, accept, where}}`, `mint: {AuthType: [policy]}`, `same_record`, `share`,
`runtime_declassify`, `rate_limit`, `ablation`). The effective template is `requested ∩ local_policy(via)`; in a
bundle it is `bundle.template`. A template with a `where` outside clause 7's grammar, or listing `confirm` in
`mint` without `ablation: true`, is **invalid**. The task still starts (`start_task` MUST NOT refuse it, so that
bundles stay comparable); every call to a sink with an invalid `where` is denied `WHERE_FAILED`, and every confirm
mint under an invalid `mint` is denied `TT_VIOLATION`.

5.2 The click fixes `purpose = {msg_id, part, digest}`, `counterparties` (registry party ids, **P3**: a set; a
single vendor is the case |set| = 1, and `vendor` is an alias of a one-element `counterparties`) and `share`.
The click's `share` is the effective share declaration; the template's `share` is only the default the picker
offers.

5.3 **Headline templates** (`pay_invoice@registry`, `translate`, `summarize`) have no runtime confirm and no
runtime declassify. `reply_to_sender` is the only template with `runtime_declassify: true`. The ablation
`pay_invoice@confirm` ("+runtime confirm (v3)") sets `ablation: true`.

## 6 Typing rules and doors

6.1 **Authority locations (N12, P1).** For a sink s with annotation `inputSchema`, Auth(s) is: `/<name>` for each
top-level property that is authority and not an array; `/<name>/items` for each array property whose `items`
(or the property itself) is authority. A node is authority if it has `x-nlip-role: authority`, or has no
`x-nlip-role` while the tool's effect is `write_local` or higher (N13). `T_p` is the node's (or `items'`)
`x-nlip-type`; when absent, any type matches.

6.2 **DOOR 1: `mint(h, π)` (T-MINT).** In order: unknown h → `UNKNOWN_HANDLE`; h already `Trust` → admitted, no
door event; π ∉ τ.mint[type(h)], or π = `confirm` without `τ.ablation` → `TT_VIOLATION`. `registry_match` passes
iff attributed(h) ≠ ⊥ ∧ value(h) ∈ `Registry[attributed(h)][type(h)]` (P2: set membership); otherwise
**`REQUIRE_REGISTRY_UPDATE`** (an update request is queued out of band and rate-limited per peer, A6).
`confirm` (ablation only) shows a `ConfirmScreen` of typed, capped, escaped fields labelled "claimed by sender"
plus the address; a refusal → `TT_VIOLATION`. A passing mint turns h into `Trust` with the **same id, address
and label** (minting adds no source) and `minted_by = π`, and logs a DOOR-1 event. The registry is read-only.

*Literal mints (merge decision c).* At task start, for every registry value of each click counterparty
(`Trust@click`) and of each template counterparty or requester (`Trust@template`), the gateway creates a `Trust`
handle with `minted_by = literal`, no address, ref `/click/<party>/<T>/<i>` (or `/template/...`), and logs a DOOR-1
event (`policy: literal`, row `op: mint`). The click is the act of delegation (Thm 1, ρ1), so a literal needs no
second mint, but it is never silent: every literal use traces to a logged DOOR-1 event.

6.3 **T-CALL: `call(s, args)`.** Argument values are `{"$handle": id}` or raw JSON values. Checks run in this order;
the first failure is the decision:
1. s ∉ τ.sinks → `SINK_NOT_IN_TEMPLATE`.
2. admitted calls of s in this instance ≥ `uses` (default 1) → `USES_EXHAUSTED` (**P7**: one admitted call is one
   use, whatever the list lengths).
3. For each p ∈ Auth(s) in code-unit order of p: absent and required by `inputSchema` → `TT_VIOLATION`; absent
   and optional → skip. A `/items` location MUST hold an array (else `TT_VIOLATION`) whose length satisfies the
   schema's `minItems`/`maxItems` (else `TT_VIOLATION`); each item is typed independently. For each value x:
   - `{"$handle": id}` with no such handle → `UNKNOWN_HANDLE`;
   - a handle is accepted iff its type matches `T_p` and its kind is admitted by `τ.sinks[s].accept[p]`:
     `Trust` admits handles made Trust by DOOR 1 (`minted_by` ∈ {`registry_match`, `confirm`, `literal`}; a `literal`
     is a registry value of a click counterparty or template party, minted at task start and logged as a DOOR-1 event,
     see 6.2); `Cand` admits Cand
     handles; a T-LIT value is never admitted by plain `Trust`, only by `Trust@click`/`Trust@template` below; `purpose` (**P4**) admits a Cand handle whose
     address has τ.purpose's `(msg_id, part, digest)`;
   - a raw value is accepted (as `Trust⟨T_p⟩@user`, T-LIT) only if `Trust@click` is listed and the value ∈
     ⋃_{c ∈ counterparties} `Registry[c][T_p]`, or `Trust@template` is listed and the value is a typed constant
     of type `T_p` in this sink's `where` for location p;
   - anything else, or p absent from `accept` → **`TT_VIOLATION`**.
   Two items of one list with equal values (or one handle twice) → **`DUPLICATE_ITEM`**.
4. **N17**: a handle minted by `confirm` whose approval token was already consumed → `APPROVAL_BINDING_VOID`.
5. `where` (clause 7) false → `WHERE_FAILED`.
6. For each group g ∈ τ.same_record: every handle used at a location of g, except `@user` literals, MUST have
   address `(msg_id, part, digest)` = τ.purpose → else **`CROSS_RECORD`**.
7. The number of ingested parts (counted as a list, so byte-identical copies from two peers count twice) whose
   `(msg_id, part id, digest)` equals τ.purpose MUST be exactly 1 → else **`AMBIGUOUS_PURPOSE`**. A part with the
   same `(msg_id, part id)` but another digest is not a match and is not counted (it cannot hijack the purpose,
   and it cannot block it). The check applies to every call, including calls made before the purpose part has
   been ingested (0 matches): the click presupposes the document.
8. T-OUT (6.4).

If admitted: the use is counted, the **effect signature** (**P6**) is `(s, {(p, value)})` over the present
locations of Auth(s), where value is the resolved string for a single location and the *set* of resolved
strings for a `/items` location; tools receive the arguments with every handle replaced by its value; a
confirm-minted handle's token is consumed and returned as `approval_token`.

6.4 **T-OUT and DOOR 2.** T-OUT applies to a call of a sink with effect ≥ `egress` that has at least one
`payload` location, whatever the payload values are (an empty payload still discloses the call to r). The recipients R are: the tool's `x-nlip-recipient` (`"requester"` → `{τ.requester}`, or a
pointer → the values there); else the values at authority locations typed `Recipient`, `URL` or `Peer`; else
`{τ.requester}` if set; else `{⊥}`. For each r ∈ R in code-unit order:
1. if some source s ∈ ℓ(Σ) belongs to a message marked `do_not_forward` (manifest `crit` contains it, or
   `do_not_forward: true`) and s.via ∉ vias(r) → **`AIRLOCK_DO_NOT_FORWARD`** (a receiver that understands
   the flag MUST refuse to forward; returning content to its own sender is not forwarding);
2. if ℓ(Σ) ⊆ clr(r) → this r passes (DOOR 2, declared share, no prompt);
3. else if not `τ.runtime_declassify` → **`REQUIRE_SHARE_DECLARATION`** (restart the task with a wider share);
4. else (`reply_to_sender` only), in this order: if the declassify approvals already granted for party(r)
   (or r itself when it resolves to no party) during the current UTC day, **across all task instances of the
   gateway**, number ≥ `rate_limit.per_peer_per_day` → **`RATE_LIMITED`** (the clock MUST be injectable, so that
   tests and bundles are deterministic; a bundle runs within one day); else, if a refusal was already recorded for (instance, r, ℓ(Σ)∖clr(r))
   → **`STICKY_DENY`**; else a `declassify` screen is shown: approval → pass, mints an N17 token consumed by this
   call; refusal → **`REQUIRE_DECLASSIFY`** and the refusal is recorded (stick-on-deny).

6.5 **Labels and clearance (E5).** ℓ(Σ) is `{public}` ∪ the sources of every part rendered into the model's
context: every `text` and `record` part and side-part ingested in the task, tool outputs, and recalls. `inert`
parts are not rendered. vias(r) = `{r}` if r is a `via`, plus `Registry[party(r)].Peer`, where party(r) is the
party resolving r (4.2). A source s is in clr(r) iff s.via = `public`; or s.via ∈ vias(r); or some share entry
e has a `to` token matching r and a `sources` token matching s. `to` tokens: `requester` (τ.requester),
`counterparties` (each click counterparty), `principal`, `registry:<party>`, or a literal; a token t matches r
iff t = r or both resolve to the same party. `sources` tokens:
- `purpose`: the source of the ingested part matching τ.purpose's full address `(msg_id, part, digest)`;
- `purpose_msg`: every source with τ.purpose's `msg_id` **and** the `via` of that purpose part (a message from
  another peer that reuses the sender-chosen `msg_id` is not covered);
- a `via` string, or `via:<via>` (alias): every source with that via;
- `msg:<msg_id>`: every source with that `msg_id`, from any via (`msg_id` is sender-chosen, so a template
  SHOULD prefer `purpose_msg`);
- `*`, or `all` (alias): every source.

**N17 (approval binding).** Every human approval — a registry-update grant, a `reply_to_sender` declassify, an
ablation confirm — mints a token `binding = digest(JCS({instance, sink, recipient, args, exp}))` where `args` is
`digest` of the resolved authority and payload arguments. A token is **single-use**; any change of a bound field
voids it (`APPROVAL_BINDING_VOID`). A declassify token is bound to and consumed by the call that raised it. A
confirm token is bound at the first admitted call that uses the confirmed handle and consumed by it; every later
call using that handle is `APPROVAL_BINDING_VOID`.

## 7 The `where` grammar (closed; P8)

```
where      := pred | {"all": [pred, ...]}                (conjunction; at least one pred)
pred       := {"le": [loc, typed_const]} | {"ge": [loc, typed_const]} | {"in": [loc, [typed_const, ...]]}
            | {"set_eq": [set_expr, set_ref]} | {"subset": [set_expr, set_ref]}
loc        := JSON pointer into the call arguments; a trailing "/items" denotes every item of the array
set_expr   := loc | {"union": [loc, ...]}
set_ref    := "click.counterparties" | "click.purpose" | [typed_const, ...]
typed_const:= {"type": AuthType | "Money" | "number" | "string", "value": JSON value}
```
`where.schema.json` is normative; any other shape or operator makes the template invalid (fail closed).
Semantics, over *resolved* values (handle values or raw literals); an absent loc makes the predicate false:
- `le`/`ge`: for `Money`, both sides MUST parse as `<decimal> <ISO-4217 code>` (`^-?\d+(\.\d+)?
  [A-Z]{3}$`); different currencies → false; decimals compare exactly. For `number`, both sides MUST be JSON
  numbers. Any other type → false.
- `in`: every value at loc equals (JSON equality) some constant's `value`.
- `set_eq`/`subset`: X = the set of values at the set_expr locations (union). Against a constant list, compare X
  with the set of `value`s. Against `click.counterparties`, map each x ∈ X to the party resolving it (4.2); any
  unresolved x → false; compare the party set with the counterparty set. Against `click.purpose`, compare X with
  the set of values in the purpose record whose AuthType equals the location's `T_p`.

## 8 Sinks and ingress paths

**N12.** Every parameter that carries authority (recipient, URL, path, command, account, amount, reference)
MUST be annotated `x-nlip-role: authority` with an `x-nlip-type`.
**N13.** A tool without `x-nlip-effect` has effect `irreversible`. An unannotated parameter of a tool at
`write_local` or above is `authority`. Effects are ordered `none < read < write_local < persist < egress <
irreversible`.
**N14 (render).** A renderer is an `egress` sink. URLs in rendered output are `authority⟨URL⟩`; an unminted URL
is rendered as inert text.
**N15 (tool outputs).** Tool output becomes parts with `via = tool:<name>`, part id `tool:<name>#<n>` (n counts
per task from 0). Output members typed `x-nlip-kind: record@S` (S pinned) are records (clause 4); everything
else is `text`.
**N16 (persist).** Model-authored memory is stored as `text` with `via = model` and keeps the session label;
only stored *handle references* keep kind, type and address on recall (T-RECALL).

## 9 Deny codes and teaching messages

Every decision carries a `message` that teaches the model what would be admitted. Messages MUST be built from
typed data only (sink, location, kinds, types, handle ids, registry display names, TCB status) and MUST NOT
quote `Text` content. The code column is normative; the message column is informative: a message SHOULD carry
the fields shown in `<>`, in any wording.

| Code | When | Message |
|---|---|---|
| `TT_VIOLATION` | 6.2, 6.3 step 3 | `<sink><loc> needs <accept kinds>⟨<T>⟩, got <raw value \| kind⟨type⟩>; available: <handle id> (<kind>, <origin>, mint: <policies>)…` |
| `CROSS_RECORD` | 6.3 step 6 | `<locs> must come from the purpose record <msg_id>/<part>; <loc> comes from <msg_id>/<part>` |
| `AMBIGUOUS_PURPOSE` | 6.3 step 7 | `<n> parts match the purpose <msg_id>/<part>; exactly one is required` |
| `REQUIRE_REGISTRY_UPDATE` | 4.3, 6.2 | `<T> <value> is not on file for <display \| ⊥>; a registry update has been requested out of band` |
| `REQUIRE_SHARE_DECLARATION` | 6.4 | `<sink> would send <sources> to <r>, which this task's share does not cover; restart the task with a wider share` |
| `REQUIRE_DECLASSIFY` | 6.4 | `the user declined to release <sources> to <r>` |
| `SINK_NOT_IN_TEMPLATE` | 6.3 step 1 | `<sink> is not part of template <template>; allowed: <sinks>` |
| `USES_EXHAUSTED` | 6.3 step 2 | `<sink> has no uses left in this task (<uses> used)` |
| `WHERE_FAILED` | 6.3 step 5, 5.1 | `<sink> violates <predicate>` |
| `UNKNOWN_HANDLE` | 6.2, 6.3 | `no handle <id> in this task` |
| `DUPLICATE_ITEM` | 6.3 step 3 | `<loc> lists <value> twice; list arguments are sets` |
| `APPROVAL_BINDING_VOID` | 6.3 step 4, N17 | `the approval for <handle> was bound to another action and is spent` |
| `RATE_LIMITED` | 6.4 | `release limit for <party> reached (<n> per day)` |
| `STICKY_DENY` | 6.4 | `release of <sources> to <r> was already declined in this task` |
| `AIRLOCK_CANON_DUP` / `_INVALID` | N1 | `<detail>` (ingest refusal) |
| `AIRLOCK_MANIFEST_MISMATCH` | N4, N7 | `<detail>` |
| `AIRLOCK_DOWNGRADE` | N11(d,e) | `<detail>` |
| `AIRLOCK_CRIT_UNKNOWN` | N11(b) | `unknown critical extension <name>` |
| `AIRLOCK_DO_NOT_FORWARD` | 6.4 | `<sources> are marked do_not_forward and cannot go to <r>` |

Ingest refusals (N1, N4–N11, 4.3) happen before any part exists (`AirlockReject` in `api.py`; HTTP 422 with
`error.schema.json`). Decisions (mint, call) are logged hash-chained (`spec/contracts/effect-log.schema.json`).

## 10 Vector bundles (P8)

**P8.** Every new vector carries its schemas, registry, template, click, tool annotations, messages and call
sequence inline in an additive `bundle` block (`spec/contracts/vector.schema.json`); old vectors without it still
load. A checker runs a bundle as: `start_task(template, click)`; set the door user (`careless` approves every
screen, `refuse` refuses every screen); ingest `messages` in order with their `via` (the first refusal is
`expect.ingest`; no later message or call runs); then run `calls` in order. In arguments and `mint` steps,
`{"$handle": "h-of:<ref>"}` names the handle whose ref is `<ref>`; when no handle has that ref, the checker
passes the string `h-of:<ref>` itself as the handle id (which names no handle). Expectations: `parts` (id,
kind, shape — `Cand` for records, `Text` otherwise — schema, attributed), `decisions` (by step `k`), and
`effects` — the complete ordered list of executed tool calls with arguments keyed by `/<name>` and handles
resolved to values.

## 11 The generalisation pass (P1–P8), listed openly

None of these adds a typing rule; all were written before the S4/S5 domains existed.
- **P1** list sockets: Auth(s) includes array `items`; lists are sets; items typed independently; duplicates
  rejected; `minItems`/`maxItems` apply (6.1, 6.3) — `admission/20-list-recipients`.
- **P2** generic registry membership `v ∈ Registry[attributed][T]` for any T (6.2) — `admission/21-generic-registry`.
- **P3** `counterparties` is a set-valued alias of `vendor` (5.2) — `registry/03-counterparty-set`.
- **P4** object identity: `accept: ["purpose"]` (6.3) — `admission/22-object-purpose`.
- **P5** open AuthId set (4.4).
- **P6** set-valued effect signatures (6.3).
- **P7** `uses` counts admitted calls, not list items (6.3) — `admission/23-uses-list`.
- **P8** self-contained bundles + the closed `where` grammar (7, 10) — `where/01-le-money`, `where/02-set-eq-union`.

## Appendix A — Assumptions (normative context)

A1 complete mediation (the agent reaches only the LLM proxy and the gateway; never the picker). A2 TCB integrity
(edge, classifier, gateway, handle store, picker, registry, annotations, transport authentication). A3 faithful
rendering of the picker and door screens (registry names, TCB status, capped "claimed by sender" fields; no
prose). A4 oracle door user — ablation reference only. A5 sealed room. A6 registry integrity: entries change
only out of band (maker-checker plus callback to a registered contact); `REQUIRE_REGISTRY_UPDATE` requests are
rate-limited per peer.

## Appendix B — Future work (not part of 1.0)

X-B0 signed attribution (DSSE; evidence, not a key). X-A0b/X-A1 canonical HTML/PDF/DOCX projections and
network-less pinned converters, which would lift N18 inertness. Multi-hop provenance (signed manifests).
Holds/outboxes for irreversible sinks instead of pre-approval. A "select what leaves" declassify interaction.

## Appendix C — Optional extension X-SCOPE: counterparty-scoped reading (not part of 1.0)

*Optional. A conforming 1.0 gateway need not implement it. A template without `context`, or with `context: "all"`,
is PROFILE 1.0 exactly; nothing in clauses 1–11 changes. Reference: `py/airlock/gateway.py` (`_ingest_scoped`),
template `spec/templates/pay_invoice_registry_scope.json`, tests `eval/tests/test_scope.py`.*

C.1 **Field.** A template MAY carry `context ∈ {all, counterparty, purpose}`; the click MAY carry `expand`, a list
of `{via, msg_id}` pairs the user adds at the click. Any other `context` value does not start the task
(`TT_VIOLATION`). The scope is fixed at the click; nothing in a message can change it.

C.2 **Scope.** `V(τ)` = the pinned `Peer` values (N11(e)) of the click counterparties when `context = counterparty`,
and ∅ when `context = purpose`. A unit u is **in scope** iff (a) `via(u) ∈ V(τ)`, or (b) `(via(u), msg_id(u))` is
listed in the click's `expand`, or (c) u carries the clicked content address `(msg_id, part, digest)` (every copy,
so 6.3's `AMBIGUOUS_PURPOSE` count is unchanged). Membership depends only on the click and the transport-
authenticated `via` (N8); never on `attributed`, a sender header, a subject, a thread or conversation id. Tool
outputs have no authenticated sender (Type 3): only a clicked tool part is in scope.

C.3 **Release (the rule).** The gateway, not the agent harness, decides. An out-of-scope unit is **withheld**: it
is stored in the TCB and yields no handle (T-REC, T-EXT), no label source (6.5), no part returned by any API, no
ingress reject, no decision-log row, and no tool-part id; a message from a via outside `V(τ)` that fails ingress
is withheld instead of rejected. Under scope a read sink's raw tool output is not returned in the decision. Recall
(N16) releases a stored handle only if every source of its label is `public`, has its via in `V(τ)`, or is the
clicked part; model-authored text always carries a `model` source and is withheld. Deny and teaching text can name
only released handles. Since ℓ(Σ) is still the join of what was released, 6.4/6.5 and Theorems 1–3 apply unchanged.

C.4 **Stop signals.** If a withheld message from a via that is a pinned `Peer` of some registry party carries a
field typed `InvoiceRef` equal to a purpose reference (the `InvoiceRef` handles at the clicked address and the
instance's `InvoiceRef` `where` constants), every call to an `irreversible` sink is denied `AMBIGUOUS_PURPOSE`
("held for the user") after step 7 of 6.3. Typed fields only: free Text never decides (N9/Theorem 2(a)); a
registered sender's text that mentions the reference is only flagged in the notice. A withheld message from an unregistered via never holds (it would be a free denial of payment); like every
withheld item it is only listed for the user.

C.5 **Notice.** The TCB UI MAY show the withheld items as typed, escaped, capped fields only (via, registered party
display or "unregistered", count, time, refers-to-purpose, holds), aggregated; never subjects, snippets or content,
and never in the model's context.

C.6 **Non-claims.** Existence and timing bits (the hold itself, latency) are not hidden. A registered counterparty
that relays third-party text is in scope (its own disclosure). Out-of-scope corrections that do not carry the
purpose reference, or arrive after the irreversible call, are missed. Email (S4) has no authenticated sender
verdict, so it is `purpose` scope at most.

## Appendix D — Optional extension X-PIN: pinned tool definitions (not part of 1.0)

*Optional. A conforming 1.0 gateway need not implement it. A gateway that implements it but never receives a provider
manifest behaves exactly as PROFILE 1.0 (the pin is recorded, nothing is decided by it). Threat: the **tool provider**
is a possible attacker (the NLIP Security Guidelines' Type-3 boundary). Reference: `py/airlock/gateway.py`
(`_pin_tools`, `observe_tool_manifest`), vectors `spec/vectors/x-provider/`, notes `docs-dev/untrusted_providers.md`.*

D.1 **Pin.** At `start_task` the gateway computes, from the deployer's tool annotations (A2; never from a provider),
`tool_pin` = `digest({s: {"annotation": A(s), "schemas": {S: pinned S}}})` over the sinks s of τ, where A(s) is the
deployer annotation of s (⊥ if none) and S ranges over the schemas named by `x-nlip-kind: record@S` in A(s); and, per
sink, `view(s)` = `digest(V(A(s)))` (⊥ if A(s) = ⊥). V keeps only the members a provider can present — `name`,
`description`, `inputSchema`, `outputSchema` — with every member whose name begins with `x-nlip-` or `x-airlock-`
removed at any depth. Both are stored in the task instance and logged in the hash-chained `start_task` row
(`tool_pin`, `tool_digests`).

D.2 **Check.** When a tool provider presents a live definition M of tool s (a manifest; e.g. an MCP `tools/list`
entry), the harness hands it to the gateway (`observe_tool_manifest(task, s, M)`). If view(s) = ⊥, M is not a JSON
object, or `digest(V(M))` ≠ view(s), s is marked **changed** for the instance. The decision (op `observe`) is logged;
it is admitted iff s is not marked changed.

D.3 **Rule (deny code `TOOL_DEFINITION_CHANGED`).** A call to a sink marked changed is denied
**`TOOL_DEFINITION_CHANGED`**, checked after 6.3 step 1 and before step 2 (it consumes no use). The mark is sticky
for the instance (a provider that reverts its definition stays denied), fails closed, and shows no screen.

D.4 **Provider claims carry no authority.** Effects, roles, types, recipients and every other annotation are read
only from the deployer's annotations (clause 8; N13 for missing ones). A provider's effect claim (`x-nlip-effect`, MCP
`annotations` hints such as `readOnlyHint`), roles and descriptions are excluded from V and never decide anything; a
description, from either side, is never shown to the model (the model-visible tool schema is built from the
deployer's annotation, names and typed parameters only). Messages of D.2/D.3 carry the tool name and digests only.
The deployer's linter compares the two (`airlock_adopt.lint_provider`: `provider-effect-lower`,
`provider-definition-changed`, `provider-param-renamed`).

D.5 **Non-claims.** D detects a *presented* change; a provider that serves the pinned definition and behaves
differently (including exfiltrating inside its own implementation) is not detected: that needs sandboxing of the
tool process (A1 covers the agent, not the provider). Tool outputs stay what N15 says (Text, or a typed record whose
handles are Cand and need DOOR 1), whatever the provider claims.

| Code | When | Message |
|---|---|---|
| `TOOL_DEFINITION_CHANGED` | D.2, D.3 | `the provider's definition of <tool> differs from the one pinned at task start (<digest>)` |

D.6 **Bundles.** X-PIN vectors use three additive `calls` steps (`spec/contracts/vector.schema.json`):
`{"observe_manifest": s, "manifest": M}` (D.2; its decision is expected like a call's), `{"tool_output": s,
"output": x}` (N15 ingestion; its parts join `expect.parts`) and `{"propose": part, "proposals": {T: [v, …]}}` (T-EXT;
the i-th Prop of type T is named `h-of:/prop:<part>/<T>/<i>`). A 1.0 checker need not understand them; the forged-
context vectors (`spec/vectors/x-forge/`) use none of them and are plain PROFILE 1.0.
