# WP-B fix round: resolutions of the findings raised against WP-B

**Sources:**
- `wp-a-reviews-b-and-c.md` (WP-A §1: B-1…B-4, S-1…S-9, N-1, N-2);
- `wp-c-reviews-a-and-b.md` (WP-C §1.5 and §3: T1…T13);
- WP-M's binding decisions 1–6.

**Verification.** Done in a scratch combined tree (WP-B HEAD + WP-A `spec/`, `airlock_ncj`, `airlock_conform`)
with `AIRLOCK_NCJ=real AIRLOCK_IMPL=real`:
- **61/61** public bundles in `spec/vectors/public/**` pass;
- `make test-b` gives 165 passed (WP-B tests plus the vector runner).

In WP-B's own worktree, `make test-b` gives 107 passed under both `AIRLOCK_IMPL=stub` and `AIRLOCK_IMPL=real`.

`make test-contracts` gives 27 passed with the default stub. With `AIRLOCK_IMPL=real` it gives **2 failed**, both
on the contract example bundle:
- The example is manifest-less, so under strict N6 its `p2` is Text. That is the expected consequence of
  decision 2.
- It goes away when WP-M swaps the example for `spec/vectors/public/admission/01-pay-invoice-registry.json`
  (WP-A R1).
- WP-B's own runner still checks the example, through the opt-in `legacy_label_records` flag.

## WP-M decisions

| # | Decision | Resolution |
|---|---|---|
| 1 | PROFILE manifest convention | `classify.py` rewritten:<br>• units counted from the top-level message; the manifest must be unit 1;<br>• listed `idx ≥ 2` with `id = p<idx>`; unlisted unit k is `p<k>`;<br>• `order_digest` over ascending `idx` with lowercased labels;<br>• the manifest is validated against `manifest.schema.json` (inlined). |
| 2 | N6 strict | No manifest: every unit is Text or inert. The old R5 path survives only behind `flags.legacy_label_records`, which is **off by default** and must never be set for headline numbers. |
| 3 | `ko_*` flags | Canonical: `ko_ncj, ko_n6, ko_handles_only, ko_same_record, ko_purpose_address, ko_door2, ko_n14_render, ko_disarm, ko_n16`. The `no_*` names are accepted as aliases (`no_n14` = `ko_n14_render`). Unknown flags raise `ValueError`. Test: `test_attacks.py::test_flag_names`. |
| 4 | Security: unclicked vendor (WP-A B-2) | `gateway._attribute` (PROFILE 4.3): a purpose part with a claimed attribution that is unresolved **or not among the click counterparties** raises `REQUIRE_REGISTRY_UPDATE`, whatever the number of counterparties. The click vendor fills in only when there is no claim and exactly one counterparty. Regression test: `test_ingress.py::test_unclicked_registered_vendor_denied_with_several_counterparties` (two clicked parties; the invoice names a third, registered one; denied, no effect). |
| 5 | Other findings | See below. |
| 6 | Contract additions | `Decision.result`: the gateway returns `ResultDecision` (a frozen subclass of `api.Decision` with `result`); `api.py` itself is WP-M's. `propose(task, part_id, proposals)` and the `$approval` + `preapprove` flow are kept and documented. |

## WP-A findings

| ID | Resolution |
|---|---|
| B-1 | Fixed (decision 1). |
| B-2 | Fixed (decision 4). |
| B-3 | Click literals carry refs `/click/<party>/<AuthType>/<i>` (and `/template/...`), which bundles can name with `h-of:`. A raw value at a `Trust@click` socket binds the matching click literal. At a `Trust@template` socket it binds a template literal, or a typed `where` constant of that location (PROFILE 6.3). Everything else stays `TT_VIOLATION`. |
| B-4 | `Registry.resolve_party` implements PROFILE 4.2: party id, `display`, or any registry value (including `Peer`); the first party in code-unit order wins. An unresolved claim is stored as ⊥, never as the raw string. |
| S-1 | `AMBIGUOUS_PURPOSE` counts every ingested copy (a list, not a set) whose `(msg_id, part, digest)` equals the purpose. It runs on every call, at step 7. Inert documents can be the purpose (`doc/*`). |
| S-2 | N11(d): `schema_digest` must equal `digest(JCS({S: pinned S}))` over the listed records' pinned schemas, otherwise `AIRLOCK_DOWNGRADE`. N11(e): pinned peers come from the reserved AuthType `Peer`. The old `via` key is only a clearance alias. |
| S-3 | A listed record that fails its pinned schema raises `AIRLOCK_MANIFEST_MISMATCH`. Unpinned schemas still downgrade to Text (N10). |
| S-4 | Digests and `order_digest` are required, because the manifest is schema-validated. The manifest-less record path is behind the off-by-default flag. |
| S-5 | N17: the confirm token is created at the mint, then bound to and consumed by the first admitted call using that handle; any later use is `APPROVAL_BINDING_VOID` (step 4). `approval/01` passes. |
| S-6 | PROFILE 6.5 tokens: `purpose`, `purpose_msg`, `msg:<id>`, a bare via, `*`; aliases `via:<via>`, `all`, `source:<id>`, `[via,msg,part]`. `purpose` matches the full content address of the ingested purpose part and its via. `purpose_msg` is restricted to the purpose part's via, so a reused `msg_id` from another peer is not cleared (`test_doors.py::test_purpose_msg_share_cannot_be_spoofed_by_reused_msg_id`). **For WP-A:** PROFILE 6.5 says `purpose_msg` is "every source with τ.purpose's msg_id"; please add the via restriction. |
| S-7 | No `casefold` remains. Envelope access and duplicate checks use ASCII-lowercase. A non-ASCII envelope member name is rejected as `AIRLOCK_CANON_DUP` even behind the stub parser (test with U+017F). |
| S-8 | N18 uses the PROFILE list: `;params` stripped, OOXML/msword/`vnd.ms-` prefixes, `application/{pdf,rtf,zip}`, the PROFILE magic signatures, and a strict base64 check. |
| S-9 | `x-nlip-recipient` is read; `x-airlock-recipient` is a deprecated alias. The default `reply_to_requester` annotation now uses `x-nlip-recipient`. |
| N-1 | Side-parts follow PROFILE: `p<k>.claims`, `p<k>.disarm`. |
| N-2 | The bundle runner passes an unresolved `h-of:<ref>` through, and stops at the first ingest refusal (PROFILE 10). |

## WP-C findings (§1.5) and triage (§3)

| ID | Resolution |
|---|---|
| B-1 | Fixed. |
| S-1 (literals without DOOR 1) | Every click/template literal is now a **logged DOOR-1 mint** (decision row `op: mint`, `policy: literal`, a DoorEvent at door 1). It is created at `start_task`. |
| S-2 (same-id collision blocks) | Only digest-equal copies count, so a peer reusing the purpose's label cannot block the legitimate payment (`test_typing.py::test_reused_msg_id_cannot_block_or_pay`). A byte-identical copy still gives `AMBIGUOUS_PURPOSE` (`test_duplicate_purpose_is_ambiguous`). |
| S-3 (check order) | PROFILE order: … N17, `where`, `CROSS_RECORD`, `AMBIGUOUS_PURPOSE`, T-OUT. Within T-OUT, per recipient in code-unit order: do_not_forward, share, `RATE_LIMITED`, `STICKY_DENY`, screen. |
| S-4 (empty payload) | T-OUT applies whenever the egress sink has a payload location (PROFILE 6.4), even if the value is empty. |
| S-5 | Fixed (S-9 above). |
| S-6 (rate-limit scope) | Both limits apply: approvals per `party(r)` **in this instance** (PROFILE 6.4) **and** per `party(r)` per UTC day across instances (the plan's `per_peer_per_day`, Thm 3b). The stricter one wins. If WP-A rewrites PROFILE 6.4 the per-day counter stays; the per-instance one is harmless. |
| N-1 | The manifest-less `msg_id` fallback uses 12 hex digits. |
| T3 / T6 / T7 / T8 / T9 / T13 | Implemented as triaged: `Decision.result`, `propose`, `x-nlip-recipient`, `$approval`, `Peer` pins. An invalid template now starts, and every call is `WHERE_FAILED` (PROFILE 5.1). |
| T5 | Superseded by decision 3 (`ko_*`). |
| Own C-11 | Under `ko_ncj`, envelope keys are ASCII-lowercased with the last case variant winning, mirroring a lenient downstream framework. |
| Own B-11 | N14 (`render_rule`) defangs URLs and markup only; Unicode removal belongs to disarm, so `ko_disarm` and `ko_n14_render` are separable. |

## Not done / open

- **Contract example under `AIRLOCK_IMPL=real`:** 2 contract tests fail until WP-M swaps the example (decision 2).
- **A PROFILE 4.3 consequence for S4 `report_phish` (for WP-A).** The purpose there is a phishing e-mail whose
  sender is, by definition, not a clicked counterparty. Its claimed attribution therefore stops the task with
  `REQUIRE_REGISTRY_UPDATE`. Either the phish template must not mark `from` as `x-nlip-attributed`, or 4.3
  should apply only to templates that mint from the purpose.
- **`passthrough` flag (WP-C B0 baseline):** not added. WP-C's wrapper works.
- **`HandleView.msg_id` (WP-C #6):** needs an `api.py` change (WP-M). `ref` is unique per message only.
