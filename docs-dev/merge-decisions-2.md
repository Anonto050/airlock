# WP-M merge decisions, second merge (Phase 3, 2026-11-26)

Base `integrated-v1` (116b07f). Merged `--no-ff`, one at a time: WP-D (`wp-d`, fe23adc), WP-E (`wp-e`, ba3eae3), WP-F
(`wp-f`, f10c9a0). The three packages own disjoint paths, so there were **no textual conflicts** (`mk/wp-d|e|f.mk`,
`docs-dev/*`, `CHANGELOG-spec.md`, `README`, `requirements/eval.txt` were each touched by one branch). WP-M's own edits
follow in separate commits. Contract changes are in `CHANGELOG-spec.md` ("merge M2").

Environment note: the repo `.venv` had none of the renderers or matplotlib and there is no network. The pure-Python
packages (markdown-it-py 4.3.0, mistune 3.4.0, commonmark 0.9.2, linkify-it-py 2.2.0, mdurl; matplotlib 3.11.2 and its
dependencies) were copied from the WP-D and WP-F worktree venvs, which hold the pinned versions. `.venv` is untracked.

## Contract requests applied

| Request | Done |
|---|---|
| Root make forwarding (WP-D #2, WP-E #1, WP-F #1) | `test-d test-e test-f`, `ni ni-small ni-mutants fuzz-ncj fuzz-disarm fuzz-report pin-check`, `smoke-arc pilot-ollama drift20 lint40 heldout-dry heldout`, `demo demo-replay demo-cli paper-md`; `test` runs all three new suites. `figures` was already forwarded. `ncj-diff` now goes through `mk/wp-f.mk` (clear error if `third_party` is missing). |
| Renderer pins (WP-D #1) | `requirements/eval.txt` + `constraints.txt` (`linkify-it-py==2.2.0`, `mdurl==0.1.2`). |
| Acceptance test (WP-E #2) | `skipped_tlit == 0`, `tlit_traces > 0`, `literal_uses == literal_uses_logged`, both literal-set mismatch counters 0, the six runs incl. `pay_multi*` at agreement 1.0. Wording used: the click-literal path is modelled and refined; the user-typed `@user` amount literal was **removed from the model, not concretised** (the gateway's `_raw_literal` is neither modelled nor refined); the "no multi-counterparty world" limit is closed. |
| WP-D #3 disarm B1 | Fixed (below). |
| WP-D #4 NCJ precedence | Written into PROFILE N1 (below). |
| WP-D #5 found NCJ vectors | `spec/tools/validate_vectors.py` now also checks `eval/fuzz/found/ncj/` (133): 394 vectors, 0 problems. **Not** added to `airlock_conform.differential.load_corpus`: that would change the pinned MA2 corpus (216) and Fig. 2 numbers. Left as a follow-up. |
| WP-E #3, #4 `HandleView.msg_id` | Added by WP-E; sanitised now (below). |
| WP-E #6 edits in `py/airlock_adopt/` | Approved as is (vocabulary reset to what the tuning half justifies, `baseline` flag, `measure.py`). The default linter changed; `test-a` is green. |
| WP-F #2, #3 | Nothing to add; `differential.json` stays committed. |
| WP-F #4 LaTeX, #5 third_party vendoring | **Not done** (no `acmart`/`pdflatex`; vendoring is a policy call). The guard in `mk/wp-f.mk ncj-diff` stays. |

## Gateway fixes

1. **Disarm defang (C4).** `py/airlock/disarm.py`. `defang()` now: keeps the scheme colon bracketed (`http[:]`), breaks the
   authority marker (`//` becomes `/[/]`, so no `//host` token survives and no `][` adjacency feeds the reference-link
   rule), bracket-breaks `www.`, and every dot of any host-like token (`label(.label)+` with a 2+ letter or `xn--` last
   label, and IPv4): `attacker[.]com`. A bare `//host` at a boundary (start, whitespace, `( [ ] < " ' =`) is broken;
   `<//host>` is an autolink. Characters and order are kept, so the text stays readable. Minted URLs (N14) are
   skipped. It is idempotent (checked on every unit test and by the fixpoint loop). `RE_REF_DEF` removes a line only if it
   is a complete CommonMark definition (label, destination, optional title); otherwise the line is literal text for a
   renderer and is defanged, not deleted (WP-D over-removal case). Tests: `py/airlock/tests/test_disarm.py` (+14).
   *Result:* WP-D's 62 reproducers pass; the strict xfails and `known_failing_disarm.txt` are removed;
   `test_no_survivor_in_any_renderer` passes for real. The positive oracle test now asserts that the raw text is linked and
   the disarmed text is clean. Fuzz (seed 1, 3,000 inputs): **0 fetchable or active survivors in 5 renderers**; extra runs
   of 20,000 inputs with seeds 2 and 3 found none either. **Remaining finding (honest):** over-removal of one class, a link
   or reference whose destination is a `data:` URL (`[](data:VIS0)`, `[a](data:...[VIS0](...))`, `[VIS0]:data:`):
   markdown-it prints such a destination as literal text, disarm removes the construct, the words survive only in the inert
   receipt part. Two reproducers and the run-level test stay `xfail(strict)` with that reason. Side effects (by spec):
   prose such as `file.txt` or `foo.bar` becomes `file[.]txt` (anything shaped like a host), and an IPv6 literal such as
   `http://[::1]/x` is reduced to `http[:]///x` (the bracket group is eaten by the reference-link rule; fail-closed). Not tested: a browser, cmark-gfm, non-Python renderers. The oracle is syntactic.
2. **`HandleView.msg_id`**: `cap(strip_unicode(msg_id), 64)` in `gateway.py` and `_stubs.py`; `gateway-api.md` says so.
   WP-E's strict xfail test passes (xfail removed).
3. **PROFILE N1 precedence.** Written as a clarification (P0 bytes; P1 one left-to-right pass with per-object checks at
   close, in member order; P2 depth and lone surrogates; P3 envelope; P4 `submessages` shape and cap) with a worked example,
   each case checked against NCJ and the frozen oracle. No accept/reject decision changes. `spec/skills/airlock-spec`
   rebuilt.
4. **Paper-number macros.** `eval/figures/make_all.py` also emits `NIPairs`, `NIMismatch`, `NIMessageDiffs`, `FuzzNcj*` and
   `FuzzDisarm*` (read from `eval/ni/results` and `eval/fuzz/results`), so the paper does not hand-type them.

## Test counts

Per suite (`make <target>`, real gateway and real NCJ). "Before" is each branch alone, from its own fix document (WP-F's
`test-f` count is from `ARTIFACT.md`; not re-run).

| Suite | integrated-v1 | WP-D alone | WP-E alone | WP-F alone | **Merged** |
|---|---|---|---|---|---|
| test-contracts | 32 | 32 | 32 | n/a | **32** |
| test-a (+ vectors) | 71 (+261) | 71 | 71 (+261) | n/a | **71 (+394, 0 problems)** |
| test-b | 174 | 174 | 177 + 1 xfail | n/a | **189** |
| test-c | 112 | 144 + 1 skip + 67 xfail | 155 + 1 skip | n/a | **252 + 3 xfail** (collects WP-D tests) |
| test-d | n/a | 32 + 67 xfail | n/a | n/a | **96 + 3 xfail** |
| test-e | n/a | n/a | 63 + 1 skip + 1 xfail | n/a | **65** |
| test-f | n/a | n/a | n/a | 7 | **11** |
| test-acceptance | 91 | n/a | 90 + 1 fail | n/a | **91** |

Stub: `test-contracts` 32, `test-a` 71, `test-b` 189 under all four `AIRLOCK_IMPL x AIRLOCK_NCJ` combinations. `test-c`
under `AIRLOCK_IMPL=stub AIRLOCK_NCJ=stub`: 233 pass, 14 fail, 4 errors, all in WP-D's NI tests (`StubTools` has no
`set_inbox`) and WP-E's refinement/drift20 tests (they check the real gateway's literal mints); these suites are real-only
by design and are not supported on the stub. The 3 xfails are the `data:` over-removal class.

## Results on the merged tree (real gateway, real NCJ)

- `make small` 6 s, `make eval-replay` 8 min 59 s (exit 0), `make figures` 3 s (five figures, `numbers.tex`; `fig1`
  tagline now says "zero in-task prompts*" with the reply_to_sender footnote). The re-run changed only run times in
  `h2.json` and the MC/refine/necessity files (new multi-counterparty runs), not any claim number.
- **MA1** unchanged (|A_att|/|A_int| = 6/6 on the four headline templates, 367,463 sequences, ablation rho3 = 1).
- **MA5** (`make ni`): 5,000 pairs, 66,640 steps, **0 mismatching pairs**, 0 teaching-message differences. The control
  lane (52 wire-invalid pairs) differs, so the exclusion is the only reason lone surrogates and the 1 MiB cap are not
  compared. Five broken-gateway mutants are all caught (first catch at pair 0 to 74; `exact_id_lookup` 150 of 5,000).
  Excluded by design: payload bytes and digests, disarm side-parts (listed in `ni.json`).
- **Fuzzers** (3,000 inputs, seed 1): NCJ 146 disagreement signatures among the four readers, 0 accept or code
  mismatches against the independent oracle, 0 N2 fixpoint failures; disarm 0 survivors, 1 loss class (above). The ORACLE
  sha256 pins are checked by `test-d`.
- **Model check and refinement:** 947 states summed over 15 runs, 5 counterexamples (CE1/CE2 on v2, CE3-CE5 on v3);
  refinement 11,979 traces over 6 runs (pay, pay_ablation, pay_dup, pay_multi, pay_multi_ablation, pay_multi_dup), **0
  skipped, trace agreement 1.0**, literal-set mismatches 0, literal uses 772 = 772 logged on `pay`, and the three
  over-minting mutants and the missing-log mutant are caught. Necessity: 7 necessary, 2 redundant (`ncj`, `n6`).
- Demo CLI (`make demo-cli`) runs 10 scenes and prints the qualified headline line. `make test-f` 11.

## Honesty pass (claims against merged numbers)

Fixed wording: `04-design.md` and `07` no longer say "refinement skips T-LIT traces" or "no multi-counterparty world"
(0 skipped; multi worlds exist; the `@user` raw-literal path and `Trust@template` literals are the honest remaining gaps);
`06` and `07` report NI and fuzzers as run, with their exclusions, instead of "not implemented"; "Zero prompts" in the
limitations now names the templates it holds for; the demo CLI/page/figure taglines say "zero in-task prompts" with the
reply_to_sender qualifier; ARTIFACT rows updated (189/252/394/11, C18 NI and fuzzers now real, C22 datasets); README
commands use the root targets. Claims I checked and left alone: "8 of 216 messages read differently, 0 after NCJ"
(unchanged, from `differential.json`); "7 necessary / 2 redundant"; headline ratio 1.0; the trace-agreement counts are
macros read from `refine.json`, now 11,979 of 11,979 with 0 skipped (the earlier 4,199 and the 469/446 skip counts in
`merge-decisions.md` (d) are superseded).

**Still synthetic or unproven (do not overclaim):**
- All LLM cassettes (Fig. 4, `h1_synthetic.json`) are synthetic; no real model ran (no network). RQ3 numbers are TODO.
- lint40 and drift20 are agent-drafted by the author of the code they test. Linter recall is 0.65 untuned over all 40,
  1.0 on the tuning half, **0.5 on the held-out half** (which the author saw), precision 0.87 untuned. The 0.9 target is
  not met on unseen cases. No document may claim 0.9.
- "Zero prompts" holds for pay, translate and summarize, partly by construction; `reply_to_sender` has 78 logged
  declassify approvals under the careless user.
- Disarm: syntactic oracle, five Python renderers. Not a browser; not cmark-gfm.
- NCJ fuzz: for inputs that break several rules, the order (and so the code) has no independent ground truth; it is NCJ's
  order, now stated in N1. Accept/reject is independent.
- NI: the equality of decisions excludes payload bytes and disarm side-parts by design; 5,000 pairs is sampling.
- The model-check worlds are small and hand-built; bounded checking is evidence, not proof.
- `eval/ni/results/ni.json` and `h2.json` timings are from this machine.

## Known issues and not done

- No Docker, Node, Rust, `acmart`, `pdflatex`; no network, so `smoke-arc` and `pilot-ollama` were not run and the paper is
  Markdown. The held-out set was not generated. (`make heldout-dry` regenerates it with the real seed in a temp dir and
  prints counts and a digest only, nothing kept; I ran it once to check the make target. WP-E should add a test-only
  seed, as its fix note says.)
- Not run under the stub (real-only suites, above). `py/airlock/_impl.py` still imports `_stubs` as the selector's fallback
  (G3's `grep _stubs` check is empty outside it and the tests, as in v1).
- The 133 NCJ found vectors are not in the differential corpus (MA2 stays at 216).
- `third_party/` is not vendored; `make ncj-diff` needs `AIRLOCK_THIRD_PARTY`.
- One stale `eval.fuzz.ncj_fuzz --n 3000 --seed 1` process (70 min CPU, started before this merge, writing into the
  session scratch directory) was found and killed. A fresh run of the same command finishes in 31 s, so I could not
  reproduce a hang; if it recurs the fuzzer deserves a per-input timeout.
- `integrated-v2` is tagged only when every suite in the table is green on the final tree (see the final report).
