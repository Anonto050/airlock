# WP-D fix round (response to `docs-dev/reviews/wp-f-reviews-d.md`)

Everything below is in `wp-d`; `py/airlock/` and `py/airlock_ncj/` are untouched. `make -f mk/wp-d.mk test-d`:
see "Results" at the end.

| Finding | Status | Where |
|---|---|---|
| **B1** `defang` leaves URLs linkifiable | **Not fixable by WP-D (gateway code).** Fuzzer now generates the cases itself; 62 exact reproducers + 3 over-removal cases committed; fix specified | `eval/fuzz/disarm_fuzz.py` (bare domains with real TLDs, `//host`, `www.`, `ftp.`, `a@host`, defanged forms), `eval/fuzz/found/disarm/`, `docs-dev/contract-requests/wp-d.md` section 3 |
| **B2** test lets linkify-only survivors through | Fixed: strict. No survivor accepted in any renderer; known ones are `xfail(strict=True)` (run-level tests and 65 per-reproducer tests via `known_failing_disarm.txt`), so the fix flips them red. A separate un-xfailed test pins what holds today (no Unicode tag/bidi/zero-width, no element other than `<a>`) | `eval/fuzz/tests/test_fuzz_disarm.py` |
| **S1** messages not compared | Fixed: `msg` (handle ids normalised to refs) is a compared field; `message_echo` mutant is caught on that field alone | `eval/ni/ni_oracle.py`, `broken.py`, `test_ma5_ni.py` |
| **S2** recipients / payload / side-parts | Recipients compared (values from `text_of` args masked per step, so the requester never collides). Payload bytes, payload digests and disarm side-parts stay excluded and are listed with reasons | `ni_diff._masked_recipients`, `ni_oracle.EXCLUDED` |
| **S3** text-dependent ingestion rejects unlisted | Fixed: `EXCLUDED` lists lone surrogate and the 1 MiB cap with N1 references; a control lane (4 classes x 13 tasks = 52 pairs) shows each differs on ingest with `AIRLOCK_CANON_INVALID` | `ni_diff.run_wire_invalid`, `test_wire_invalid_texts_do_differ...` |
| **S4** no T-EXT / tool-output text | Added: `propose` steps (constant typed proposals about a text part, then mint and pay with the Prop handles; legacy purpose part and non-purpose parts, `msg_id` passed) and text inside `read_inbox` results (email@1 subject/body, fed to `ingest_tool_output`), `tool_parts` compared. Text-derived proposals are NOT used (Theorem 2b: text may select among registry values, so those legitimately differ) | `ni_diff.gen_steps`, `_propose`, `_ingest_tool` |
| **S5** mutants only boundary wrappers | Added `exact_id_lookup` (rare trigger: 150 of 5,000 pairs, first catch at pair 53) and `message_echo`; `make ni-mutants` records `first_mismatch_at` and mismatch counts for all five in `eval/ni/results/mutants.json`; a test checks it | `eval/ni/mutants.py`, `results/mutants.json` |
| **S6** oracle independence | Oracle rewritten with its own RFC 8259 tokenizer (no `json`, recursive descent capped at 400 levels). Checked against all 69 public NCJ vectors, independently of NCJ. N2 fixpoint property added. Claim reworded in README | `spec_oracle.py`, `ncj_fuzz.py`, `eval/fuzz/README.md` |
| **S7** 9 code mismatches | Now 0. Precedence documented in the oracle (P0..P4, citing PROFILE section 2 N1: "unless stated otherwise" and the DUP clause). **Honest caveat:** N1 does not decide the order; the one chosen is the one NCJ implements, so on that single point there is no independent ground truth. WP-A request: write it into N1 (`wp-d.md` section 4). Codes asserted equal by a test | `spec_oracle.py`, `test_fuzz_ncj.py` |
| **S8** oracle frozen by convention | Fixed: sha256 pins for `spec_oracle.py`, `disarm_oracle.py` (judge split out of the fuzzer) and `eval/ni/ni_oracle.py` in `eval/fuzz/ORACLE.sha256`, checked by a test; `docs-dev/fuzz-ratchet.md` reference removed (README is the doc) | `pin.py`, `tests/test_oracle_pin.py` |
| **S9** bare domain never generated | Fixed (see B1) | `disarm_fuzz._pieces` |
| **S10** renderer/oracle wording | README states "syntactic oracle, five Python renderers, no cmark-gfm, no browser"; `headless_browser: false` stays in every report | `eval/fuzz/README.md` |
| N1 tests in WP-M's dir | Moved to `eval/fuzz/tests/` and `eval/ni/tests/`. Side effect: `make test-c` (`pytest agent eval ...`) collects them too (about 60 s extra); request in `wp-d.md` section 2 | |
| N2 found vectors outside `spec/vectors` | Request in `wp-d.md` section 5 | |
| N3 receipts | README states that "visible text preserved" holds only if the inert receipt part is shown | |
| N4 pins | Request in `wp-d.md` section 1 | |
| N5 delete-with-manifest | Documented limitation (git is the backstop) | `eval/fuzz/README.md` |

## Notes

* The fuzzer's ddmin reproducers shrink to `//r.e`, which hides how general B1 is. The singleton `sweep()` (every
  distinct single-piece input the generator emits, judged alone) produces the readable reproducers now committed.
* MA5 after the changes: 5,000 pairs, 0 mismatches, 0 teaching-message differences, propose and tool-text steps
  exercised (counts in `eval/ni/results/ni.json`).

## Results

`make -f mk/wp-d.mk test-d`: 32 passed, 67 xfailed (the strict B1 expectations), about 60 s. Existing suites in this
worktree: `test-a` 71, `test-b` 174, `test-contracts` 32, `test-c` 144 passed + 1 skipped + 67 xfailed (112 original +
the WP-D tests that `make test-c` now also collects). MA5: 5,000 pairs, 0 mismatches; NCJ fuzz: 3,000 inputs, 0 accept
or code mismatches, 0 N2 failures, 146 signatures; disarm: 62 survivor reproducers, all expected failures.
