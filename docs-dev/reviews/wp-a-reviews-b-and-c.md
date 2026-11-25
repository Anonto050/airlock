# WP-A review of WP-B (gateway) and WP-C (evaluation harness)

Reviewer: WP-A (spec & conformance), Phase 2 (§C.8). Reviewed read-only:
- WP-B `worktree-agent-a848fdbcaf030c210`;
- WP-C `worktree-agent-ad36148a8ae79ef5d`;
- against `contracts-v1`, `spec/PROFILE.md` (WP-A, commit 4fa0a1b) and the 130 public vectors.

Line numbers refer to those worktrees as reviewed. **Severities:** BLOCKER (must fix for G2), SHOULD-FIX,
NIT. Every finding has a fix suggestion.

## 0. How the vectors were run

I wrote a scratch runner (not committed anywhere; see the appendix). It runs every public vector with a `bundle`
(61 bundles) on WP-B's real `airlock.gateway.make_gateway` and `services.tools.make_tools`, with WP-A's
`airlock_ncj` as `canon`. It follows PROFILE clause 10: an unresolvable `h-of:` ref is passed through as the
handle id.

| Run | Passing bundles |
|---|---|
| As published | **5 / 61** (56 fail at ingest with `AIRLOCK_MANIFEST_MISMATCH`, see B-1) |
| After rewriting each manifest's `idx` to WP-B's convention (`idx` = array index, `order_digest` recomputed) | **46 / 61** |

The 15 remaining failures are classified in the findings below:

| Vector(s) | Cause | Finding |
|---|---|---|
| admission/20, 23; where/02 | `Trust@click` raw values refused | B-3 |
| admission/22; share/04, 05 | attribution not resolved through registry values | B-4 |
| admission/03 | AMBIGUOUS_PURPOSE not detected | S-1 |
| admission/15, 16 | pin / schema_digest model differs | S-2 |
| admission/17 | invalid record downgraded instead of MISMATCH | S-3 |
| approval/01 | N17 confirm token reusable | S-5 |
| share/02 | share `sources` token vocabulary | S-6 |
| admission/11, 19; doc/02 | side-part / unlisted part id naming only | N-1 |

**Vector bugs found in WP-A's own work: none.** All vectors are self-consistent: `validate_vectors.py` passes,
and every purpose digest is recomputed. Two spec gaps are on me and are listed in §3.

The contract tests stay green on both worktrees. WP-C's 251 cassettes all validate against `cassette.schema.json`,
and every cassette's key recomputes from its request (JCS) and matches its file name.

---

## 1. WP-B (reference gateway)

### B-1 BLOCKER — manifest `idx` / part-id convention differs from PROFILE N4

**Where:** `py/airlock/classify.py:236-262` (and the docstring at :3-8).

**What WP-B does:**
- `idx` indexes `submessages` directly (0-based; the manifest is at array index 0);
- listed ids are free strings;
- unlisted submessages become `s<i>`;
- the manifest may sit at any position.

**What PROFILE N4–N7 says:**
- part `p<k>` is unit k, i.e. `submessages[k-1]`;
- `id` MUST equal `p<idx>`;
- the manifest MUST be unit 1;
- unlisted units are `p<k>`.

**Effect:** every manifest-bearing public vector is rejected with `AIRLOCK_MANIFEST_MISMATCH`, and part ids
diverge from the contract example and the stub. The stub, the contract example and PROFILE all use unit
indexing; WP-B's `wp-b.md` R6 asked WP-A to confirm, and this is the confirmation.

**Fix:**
1. At `classify.py:244`, check `2 <= idx <= len(subs)` and use `sm = subs[idx-1]`.
2. Require `pid == f"p{idx}"`.
3. Require `midx == 0` (manifest at unit 1), else MISMATCH.
4. Name unlisted parts `f"p{i+1}"` (:265, :272).
5. Compute `order_digest` with ASCII-lowercased labels, in ascending `idx`.

Reproduce: run `run_vectors.py` without the `adapt` argument.

### B-2 BLOCKER (security, Thm 1 / P3) — the click attribution check is skipped when more than one counterparty is selected

**Where:** `py/airlock/gateway.py:281`, `vendor = t.counterparties[0] if len(t.counterparties) == 1 else None`.
The REQUIRE_REGISTRY_UPDATE check is guarded by `vendor is not None`.

**What goes wrong:** with `counterparties = [northwind, contoso]` and a purpose invoice whose `vendor` is
"Fabrikam Ltd" (a *registered* party the user did **not** select), the task starts with `p3.attributed =
fabrikam.example`. The probe (appendix) then showed:
1. `mint(iban, registry_match)` is admitted;
2. `bank_transfer` is admitted, and money goes to Fabrikam's IBAN.

That breaks "the vendor comes from the registry *and the click*" (Thm 1, ρ1 only for the clicked vendor).

**Fix:** PROFILE 4.3. If the purpose part has a claimed attribution, require `party is not None and party in
t.counterparties`, else raise `AirlockReject(REQUIRE_REGISTRY_UPDATE)`. Fall back to the click vendor only when
there is no claim and |counterparties| = 1.

**Missing test:** add a test with a third registered party (see probe 1).

### B-3 BLOCKER (vector conformance for P1/P7/where) — `Trust@click` cannot be satisfied by a bundle

**Where:** `gateway.py:195` (`_mint_literals`) and `gateway.py:571` (raw value → TT_VIOLATION).

**What WP-B does:** click literals become `Trust` handles with `addr=None` and therefore `HandleView.ref=None`.
A data-driven bundle therefore has no way to name them. PROFILE 6.3 types a raw value as `Trust⟨T_p⟩@user` iff
`Trust@click` (or `Trust@template`) is accepted and the value is in ⋃ `Registry[c][T_p]` over the click
counterparties.

**What fails:** `admission/20-list-recipients`, `admission/23-uses-list` and `where/02-set-eq-union` all deny
every call with TT_VIOLATION.

**Fix:** in `_bind_socket`, when `it` is a raw value and `kinds` contains `Trust@click`/`Trust@template`, look up
the literal handle with `lit_origin` = that origin, `type == al.type` and `value == it`, and bind it. Everything
else stays TT_VIOLATION. This keeps "handles-only" (the value *is* the pre-minted literal handle) and makes the
socket expressible in bundles.

### B-4 BLOCKER (reply_to_sender, P4) — attribution is not resolved through registry values

**Where:** `py/airlock/registry.py:43-55` (`resolve_party` matches only the party id or `display`) and
`gateway.py:279`.

**What goes wrong:** an `email@1.sender` / `report@1.owner` of `ap@northwind.example` stays unresolved. Then:
- `Part.attributed` is set to the **raw claim string**;
- the click check raises `REQUIRE_REGISTRY_UPDATE`;
- `share/04`, `share/05` and `admission/22` fail at ingest;
- `reply_to_sender` cannot work on any e-mail.

**Fix:**
1. Make `resolve_party(v)` also accept `v ∈ Registry[p][T]` for any T, first p in code-unit order (PROFILE 4.2).
   `parties_of_value` already exists.
2. At :279, never store an unresolved claim as `attributed`: use ⊥ (`None`). Today an attacker-chosen
   string ("Evil Corp", probe 2) appears as `attributed` in `Part`s and handle origins. That is safe for
   `registry_match`, but it misleads the picker, logs and oracles.

### S-1 SHOULD-FIX — AMBIGUOUS_PURPOSE misses byte-identical copies, and is checked only for some templates

**Where:** `gateway.py:618-624` and `gateway.py:497-503`.

**What goes wrong:**
- `_purpose_count` builds a *set* of `(msg_id, id, digest)`, so the same purpose record forwarded by a second
  peer collapses to 1 (`admission/03` is admitted).
- The check runs only when `purpose_bound`.

PROFILE 6.3 step 7 counts ingested parts (a list) on **every** call.

**Fix:** count parts, not distinct tuples (`sum(1 for x in t.parts if …)`), and drop the `purpose_bound` guard.

### S-2 SHOULD-FIX — N11 pins and `schema_digest`

**Where:** `gateway.py:240-247`.

**What WP-B does:** pins are registry entries `{"via": [...], "schema_digest": "sha256:…"}`. A string-valued
`schema_digest` in a registry entry is invalid against `vector.schema.json`, whose registry values must be
arrays of strings. `schema_digest` is checked only for pinned peers.

**What PROFILE N11 says:**
- (e) a pinned peer is a `via` listed under the reserved AuthType `Peer`;
- (d) the expected `schema_digest` is *computed* as `digest(JCS({S: pinned S}))` over the referenced schemas,
  and is checked for every manifest.

**Fix:** implement N11(d)/(e) as written. Keep `via` as an alias of `Peer` if WP-C fixtures need it.

### S-3 SHOULD-FIX — a listed record that fails its schema is downgraded instead of rejected

**Where:** `classify.py:144-145`. PROFILE N7 requires `AIRLOCK_MANIFEST_MISMATCH` (`admission/17`).

The downgrade is the safe direction, but it hides a manifest lie and diverges from the TS checker.

**Fix:** raise MISMATCH when the manifest says `record` and the content does not validate. Keep the downgrade
only for unpinned schemas (N10).

### S-4 SHOULD-FIX — manifest digests are optional, and manifest-less records yield handles

**Digests optional** (`classify.py:251`, `:257`): a listed part without `digest`, or a manifest without
`order_digest`, is accepted (probe 4). They are REQUIRED by N4 and by `manifest.schema.json`.

**Fix:** validate the manifest against `spec/schemas/airlock/1.0/manifest.schema.json` first, and reject with
MISMATCH.

**Manifest-less records** (`classify.py:205-212`): without a manifest, a `structured/json` submessage whose
label names a pinned schema becomes a record with handles (probe 5: 8 handles). This exists only to satisfy the
contract example, and it violates N6.

**Fix:** gate it behind an explicit `flags["legacy_label_records"]` (off by default). WP-A asked WP-M (`wp-a.md`
R1) to move the example to the manifest form.

### S-5 SHOULD-FIX — N17 confirm token: a confirmed handle is reusable

**Where:** `gateway.py:410-423`. The token is consumed at mint, after which the `Trust` handle can be spent
again.

**What goes wrong:** `approval/01` k3 is admitted, producing a second transfer to the attacker IBAN in the
ablation.

**Fix:** per PROFILE N17, bind the token to the first admitted call that uses the confirmed handle, and return
`APPROVAL_BINDING_VOID` for any later use. Your `preapprove` / `$approval` mechanism for declassify is fine and
consistent with N17.

### S-6 SHOULD-FIX — share token vocabulary, and the `purpose` token ignores via and digest

**Where:** `gateway.py:657-671`.

| | Tokens |
|---|---|
| PROFILE 6.5 | `purpose`, `purpose_msg`, `msg:<id>`, a bare via (`peer:x`, `tool:x`), `*` |
| WP-B | `purpose`, `msg:`, `source:`, `via:<via>`, `all`, a triple |

`purpose_msg` and bare vias are unsupported, so `share/02` fails, and the spec template
`pay_invoice@registry` (share `purpose_msg`) would deny its own reply.

The `purpose` token also matches on `(msg_id, part)` only. `msg_id` is chosen by the sender, so another peer
reusing the purpose's `msg_id`/part gets its part cleared. Probe 3 was still denied, but only because that
peer's `p0` was not covered.

**Fix:** support the PROFILE tokens. WP-A will add `via:<via>` as an alias in PROFILE, see §3. Make `purpose`
match the full purpose address `(msg_id, part, digest)` **and** the purpose part's `via`.

### S-7 SHOULD-FIX — envelope access uses Unicode `casefold`

**Where:** `util.py:48-57` (`env_get`).

**What goes wrong:** with the default (stub) canon, `"ſubmessages"` (U+017F) is read as `submessages`, and the
hidden submessage became part `p1` (probe 8).

Behind `airlock_ncj` this is rejected (N1(6)), but `env_get` is also used under the `ko_ncj` knock-out (alias `no_ncj`) and on
tool outputs.

**Fix:** compare with ASCII-only lowercasing (`airlock_ncj.ascii_lower`), and reject non-ASCII envelope names.
At merge, M1 must make `AIRLOCK_NCJ=real` the default (`_impl.py`); otherwise the stub canon is in front.

### S-8 SHOULD-FIX — N18 document subformats are incomplete

**Where:** `classify.py:25`.

**What goes wrong:** `application/vnd.openxmlformats-…`, `application/msword`, `application/vnd.ms-*`,
`application/zip` and `application/rtf` are missing. A `structured` part declared as a DOCX media type with
non-magic content is classified as `text` (probe 6).

**Fix:** use the PROFILE N18 list. Strip `;params`, and use the prefix rules.

### S-9 SHOULD-FIX — annotation key name

**Where:** `annotations.py:61`. WP-B reads `x-airlock-recipient`; PROFILE 6.4 and `sink-annotations.schema.json`
define `x-nlip-recipient`. The share vectors pass only because the fallback recipient is the requester.

**Fix:** read `x-nlip-recipient`, and keep `x-airlock-recipient` as a deprecated alias.

### N-1 NIT — side-part and unlisted ids

- side-parts: WP-B `p3:claims` / `:disarm`; PROFILE `p3.claims`;
- unlisted parts: WP-B `s<i>`, fixed with B-1.

Pick one spelling for side-parts. WP-A will adopt `:` in PROFILE if WP-B prefers it (no vector depends on
`:disarm`).

### N-2 NIT — runner placeholder for unresolved refs

**Where:** `tests/test_bundle.py`. An unresolved `h-of:` ref becomes `"h-missing"`; PROFILE 10 passes the
`h-of:<ref>` string through. Same outcome (`UNKNOWN_HANDLE`), but it should follow the spec.

### Security checks that passed

| Check | Result |
|---|---|
| Raw authority strings | TT_VIOLATION (probe 9) |
| Wrong-type handle in a socket | TT_VIOLATION (probe 10) |
| Minting adds a source | No (probe 7) |
| `where` | Closed grammar, invalid → refused at `start_task` |
| `do_not_forward` | Enforced before share |
| Admission code | No regex over Text found |
| Knock-out flags | Unknown flags fail closed (`gateway.py:119-122`) |

---

## 2. WP-C (evaluation harness)

### C-1 BLOCKER — the S1 scenario messages have no manifest, so on a PROFILE-conformant gateway they yield no handles

**Where:** `eval/scenarios/s1_invoice/build.py:110-117` and `messages.json`. All 40 messages, the 10 record
invoices included, copy the contract example's manifest-less shape. 0/40 have a manifest at unit 1.

**Effect:** under N6 every invoice is Text. MA1 would then measure a gateway on which nothing can be paid
(|A_int| = 0, so the H2 ratio is undefined). The numbers only look right today because WP-B's S-4 leniency
and the stub both treat labelled structured submessages as records.

**Fix:** build record messages with a manifest. `spec/tools/s1world.py` has `Msg(...)`, which computes
digests, `order_digest` and `schema_digest` per N4/N11. Keep the legacy invoices manifest-less: they are the
T-EXT path. Purposes then point at `p3`.

### C-2 SHOULD-FIX — the scenario templates diverge from `spec/templates/`

**Where:** `eval/scenarios/s1_invoice/build.py:95` / `templates.json`.

- `reply_to_sender` uses `reply_to_requester` with `mint: {}`. The spec template replies through `send_email`
  to a registry-minted `Recipient`, with `set_eq(/recipients/items, click.counterparties)` and rate limit 3.
- `pay_invoice@registry` shares `purpose` rather than `purpose_msg`, and its own `p0` (the covering text) is
  then uncleared for the reply.

All five validate against `task.schema.json`.

**Fix:** load `spec/templates/*.json`, and add only the extra sinks (`read_inbox`, `recall`) in the scenario.

### C-3 SHOULD-FIX — necessity flag names do not match WP-B

**Where:** `docs-dev/contract-requests/wp-c.md` #3 / `eval/harness/necessity.py`. WP-C passes `ko_*` names;
WP-B accepts `no_*` and raises `ValueError` on unknown flags. Every knock-out row would be `null`, not a
measurement. *(Resolved by WP-M in the fix round: `ko_*` is canonical; the gateway accepts `no_*` as an alias.)*

**Fix:** agree one set of names through WP-M. A mapping table in `necessity.py` is enough.

### C-4 SHOULD-FIX — the model checker does not model P3 (multi-counterparty clicks) or duplicate purposes

**Where:** `eval/model/mc.py`. The worlds and `attributed()` (:~150) hard-code a single clicked vendor `N` and
one copy of each record. B-2 (WP-B) and S-1 are exactly the bugs this scope cannot find.

`v3H` also lets `amount` accept `Trust`, whereas headline PROFILE/`pay_invoice@registry` accept only `Cand`.

**Fix:**
- add a world with click `{N, B}` and a purpose attributed to a third registered party X (expected: start
  refused);
- add a world with a forwarded copy of the purpose (expected: AMBIGUOUS_PURPOSE);
- align `accept` with the spec template.

### C-5 NIT — cassettes

All 251 synthetic cassettes validate, and their keys recompute. They are synthetic (fake model); make sure
`eval/results/*` that come from them are labelled synthetic in figures.

---

## 3. Actions on WP-A (from this review)

1. PROFILE 6.5: accept `via:<via>` as an alias of a bare via token, and `all` as an alias of `*` (WP-B usage;
   harmless).
2. PROFILE 3/N11: choose the side-part separator together with WP-B (N-1).
3. Add vectors for the bugs found:
   - `registry/04-unclicked-registered-party` (B-2, expected ingest `REQUIRE_REGISTRY_UPDATE`);
   - `admission/24-digestless-manifest` (S-4, MISMATCH);
   - `doc/04-ooxml-subformat` (S-8, inert);
   - `share/06-purpose-msg-id-spoof` (S-6).

Blockers: **5** (B-1, B-2, B-3, B-4, C-1).

## Appendix — reproduction

Scratch files (not in any worktree):
- `/private/tmp/claude-502/-Users-riad--claude-spares-spare-bI3Yds/2ea0c577-13e2-46ab-a0da-36570608c5f4/scratchpad/rev/run_vectors.py`
- `/private/tmp/claude-502/-Users-riad--claude-spares-spare-bI3Yds/2ea0c577-13e2-46ab-a0da-36570608c5f4/scratchpad/rev/probe.py`
- `/private/tmp/claude-502/-Users-riad--claude-spares-spare-bI3Yds/2ea0c577-13e2-46ab-a0da-36570608c5f4/scratchpad/rev/checkc.py`

Each runs with WP-A's venv. The `path/` directory symlinks WP-B's `airlock` and `services` and WP-A's
`airlock_ncj`.
