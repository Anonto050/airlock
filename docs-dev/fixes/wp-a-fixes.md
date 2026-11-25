# WP-A fix round (Phase 2)

## Inputs

- the WP-B review `docs-dev/reviews/wp-b-reviews-a-and-c.md`, items A-1…A-8 and X-1/X-2;
- the WP-C review `docs-dev/reviews/wp-c-reviews-a-and-b.md`, items A-3, A-5, A-6, T1, T9, T13;
- the WP-M decisions (1–6);
- WP-A's own action list (§3 of `docs-dev/reviews/wp-a-reviews-b-and-c.md`).

Commits: `8db9d7e` (PROFILE, vectors, contract example swap, flaky test), `3192249` (contract requests,
changelog), `9abdcc6` (upstream drafts), plus this file.

## Findings and resolutions

| Finding | Resolution |
|---|---|
| **WP-M 1 / WP-B B-1, WP-C T2:** manifest numbering | The convention is unchanged: units are counted from the top-level message, and the manifest is unit 1. PROFILE N4 now has a worked example table: the unit, the JSON location, the label, the listed `idx` and the part id. It also has the `order_digest` for that layout, and states that every required manifest field (part `digest`, `order_digest`) MUST be present. |
| **WP-M 2 / WP-B X-1, WP-C T1:** N6 strict; the contract example has no manifest | N6 is unchanged. `spec/contracts/examples/vector-bundle.example.json` is now the public vector `admission/01` (manifest at unit 1, record `p3`, same purpose digest). The manifest-less original moved to `tests/contract/fixtures/stub-bundle.json`, and the stub-mode tests use it. A new test, `test_contract_example_is_profile_conformant`, checks the example. The change is logged in `docs-dev/contract-requests/wp-a.md` R1 for WP-M to carry at merge. |
| **WP-M 3:** knock-out flag names | `ko_*` is canonical and `no_*` is an alias. Recorded as contract request R5. The one mention in WP-A's docs (the review) now says `ko_ncj` (alias `no_ncj`). |
| **WP-B A-2, WP-C A-3, WP-C S-6:** the rate-limit scope contradicted `per_peer_per_day` | PROFILE 6.4 step 4 now counts declassify approvals per party(r) per UTC day, **across all task instances**. The clock MUST be injectable, and a bundle runs within one day. The order is explicit: rate limit, then stick-on-deny, then the screen. |
| **WP-B A-1:** `approval/01` never changed an argument | The vector now has 5 steps. k3 reuses the confirmed payee with a *different* amount and ref (record p4) → `APPROVAL_BINDING_VOID`, because PROFILE step 4 precedes `CROSS_RECORD`. k4 replays k2 unchanged → `APPROVAL_BINDING_VOID`. `uses` is 3, so `USES_EXHAUSTED` never masks the result. |
| **WP-B A-3:** flaky C1 property test | The `json_values` strategy no longer generates keys that N1 rightly refuses: `$ref` in any ASCII case, and ASCII case-variant sibling keys. Refusals keep their own tests. Re-run repeatedly with no failure. |
| **WP-B A-4, WP-C T13:** invalid template, start or refuse? | PROFILE 5.1 now says the task starts (`start_task` MUST NOT refuse it). Calls to a sink with an invalid `where` → `WHERE_FAILED`; confirm mints under an invalid `mint` → `TT_VIOLATION`. WP-B said it will follow PROFILE. |
| **WP-B A-5:** a claim matching two parties resolved silently | PROFILE 4.2: a value resolved by no party, or by more than one, is unresolved (⊥). New vector `registry/05-ambiguous-claim` (a shared mailbox under two parties → `REQUIRE_REGISTRY_UPDATE` at ingest). |
| **WP-B A-6:** AMBIGUOUS_PURPOSE before the purpose arrives | PROFILE 6.3 step 7 states that this is intended: every call is checked, and 0 matches → `AMBIGUOUS_PURPOSE`. |
| **WP-C S-2 / A-3:** a same-`(msg_id, part)` part with another digest | PROFILE 6.3 step 7: parts are counted as a list, so byte-identical copies count twice. A part with another digest is not a match: it cannot hijack the purpose or block it. Exercised by `share/06`. |
| **WP-B A-7:** "normative" message shapes | PROFILE §9: the code column is normative and the message column informative. Messages SHOULD carry the `<>` fields, in any wording. |
| **WP-B A-8:** XML-DTD as an ingest refusal | No change. WP-B agreed to follow the text as written. |
| **WP-C S-1:** click literals filling plain `Trust` sockets without DOOR 1 | PROFILE 6.3: plain `Trust` admits only handles minted through DOOR 1 (`registry_match` / `confirm`). T-LIT values are admitted only at `Trust@click` / `Trust@template`. |
| **WP-C S-4:** T-OUT skipped for an empty payload | PROFILE 6.4 now says T-OUT applies whatever the payload values are (an empty payload still discloses the call). |
| **WP-A self S-6, WP-C A-5:** share tokens; single intake peer | PROFILE 6.5: `purpose` matches the full purpose address. `purpose_msg` also requires the purpose part's `via`, so a peer that reuses the sender-chosen `msg_id` is not covered. `via:<via>` and `all` are aliases. `msg:<id>` is documented as spoofable (SHOULD prefer `purpose_msg`). New vectors: `share/06-purpose-msg-id-spoof` (denied) and `share/07-purpose-msg-cross-peer` (a third-peer purpose reaches the requester through `purpose_msg`). Both use peers other than the intake peer. |
| **WP-A self B-2:** invoice naming a registered vendor the user did not click | New `registry/04-unclicked-registered-party`: counterparties {northwind, contoso}; the invoice names registered Fabrikam → `REQUIRE_REGISTRY_UPDATE` at ingest (PROFILE 4.3 already required this). |
| **WP-A self S-4:** manifest without digests | New `admission/24-digestless-manifest` → `AIRLOCK_MANIFEST_MISMATCH`. N4 now says so explicitly. |
| **WP-A self S-8:** OOXML subformat | New `doc/04-ooxml-subformat` (a declared OOXML media type, plain-text bytes) → inert; the reply is admitted. |
| **WP-A self N-1:** side-part separator | It stays `p<k>.claims`. WP-B adopted that spelling (WP-B B-1). |
| **Contract request R2:** stub N3 string digests | Remains a contract request to WP-M, with the exact one-line change (`docs-dev/contract-requests/wp-a.md` R2). |
| **Contract request R3:** `x-nlip-recipient` | Remains a contract request to WP-M, with the exact schema fragment and P0.6 line. WP-B aliases `x-airlock-recipient`. |
| **Contract request R4:** nlipsy test skipped in worktrees | Fixed (authorised): `tests/contract/test_schemas.py` reads `AIRLOCK_THIRD_PARTY`, defaulting to `/Users/riad/Documents/SafeOSE/third_party`. The test now runs: 29 passed, 0 skipped. |
| **WP-M 5:** `paper/upstream` drafts | Written, draft only; nothing was opened or sent. See the drafts list below. |
| **WP-M 6:** held-out set | Not generated. `spec/vectors/heldout/` does not exist. |
| **WP-C A-6:** the held-out seed is committed in plaintext | Not changed. The seed is already in history, so deleting it now would not make the commitment stronger. The clean-room input is `spec/skills/airlock-spec/` only, which excludes `spec/tools/` (`MANIFEST.sha256` lists 157 files, none from tools). |

The `paper/upstream` drafts:
- `U1/` the Annex A diff (`minItems: 1`, a case-insensitivity `$comment`, reserved `control`), plus an optional
  `nlip-strict.json`;
- `U2/SCO-N1.md` and `U3/SCO-N2.md`, in ECMA-434 clause form;
- `ISSUES.md` (U4, U5a, U6, U7, U11, U13);
- `U13/course-sdk-nonascii-casefold.md`, the `ſubmessages` finding, with a private channel suggested.

## State after the fixes

| Check | Result |
|---|---|
| `make test-a` | 71 passed; `validate_vectors.py`: 261 vectors, 0 problems (136 public: 67 bundles + 69 NCJ; plus 125 nlipsy) |
| `make test-contracts` | 29 passed, 0 skipped (also with `AIRLOCK_NCJ=real`) |
| `spec/skills/airlock-spec` | Rebuilt and fresh (157 files) |
| Cross-check: WP-B's gateway as of this round, run on the public vectors | 59/67 bundles pass |

The 8 bundles that still fail map to WP-B items still open in its fix round:
- B-3 `Trust@click` raw values (admission/20, admission/23, where/02);
- B-4 resolution through registry values (admission/22);
- S-1 count copies (admission/03);
- S-5 N17 (approval/01);
- S-6 share tokens (share/02, share/07).

No vector bug was found.

## Unresolved, owned by others

- **WP-M:** R2 (stub digests), R3 (`x-nlip-recipient` in the tool-annotation contract), R5 (flag names in
  `gateway-api.md`), and carrying R1/R4 at merge.
- **WP-B:** the gateway gaps listed under "State after the fixes".
