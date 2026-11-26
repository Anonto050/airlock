# WP-E review of WP-F (branch `wp-f`, commits a04125c, e58b6dc)

Reviewer: WP-E. Method: `git archive wp-f` into a scratch tree outside both worktrees (`/private/tmp/claude-502/sf`, with a
second copy `sf2` sharing its venv), `scripts/bootstrap.sh` plus `pip install -r requirements/eval.txt`, no WP-F worktree
touched, no network except pip. Numbers are from `eval/results/` of WP-F's tree (the integrated-v1 results plus its own figures).

## Verdict

Figures, demo and tests are sound and mostly honest: the synthetic Fig. 4 is loudly labelled, the paper marks every unrun
experiment `TODO`/"not run", and nothing claims live-LLM, TS-checker or held-out results. Three statements overreach
(blockers B1-B3) and several ARTIFACT/README rows do not match what runs. None needs new experiments, only wording and
numbers.

## 1. ARTIFACT.md claims, run in scratch

| Row | Result |
|---|---|
| C1 `make test-contracts` | 32 passed. **Works.** |
| C2 `make test-a` | 71 passed, `261 vectors, 0 problem(s)`. **Works.** |
| C3 `make test-b` | 174 passed. **Works.** |
| C4 `make test-c` "113 passed, 2 min" | **113 passed in 125 s.** Works. |
| C5 `make test-acceptance` "91 passed, 80 s" | **91 passed in 80 s.** Works. |
| C6 `make ncj-diff` | stdout matches (`216 cases; before: 8, after: 0`), `differential.json` byte-identical. **Works, but** only because `/Users/riad/Documents/SafeOSE/third_party` exists at its absolute default. A clean checkout has no `third_party/` (no `.gitmodules`), so the official/course/Annex A readers are `available=False` and the table silently changes. Claim row says "needs `third_party/`" but gives no way to get it. |
| C8 `make necessity`, C9 `make mc refine` | Run in 7 s; numbers match (743 states summed over 15 runs, 5 CEs, refine 1.0). **Works.** C9 text "100 % trace agreement" is true only of concretisable traces (B1). |
| C10 `make small` "about 5 min, not timed" | **Works, 6 s.** The runtime is wrong by 50x. Note the K=2 model check there does not produce CE1 (only CE2-CE5), unlike K=3. |
| C11 `make figures` "5 s", deterministic | **Verified.** Two runs byte-identical (all 10 figure files and `numbers.tex`), and identical to the committed files, under the pinned matplotlib. |
| C12/C13 demo | `demo-cli` runs in 1 s, 10 scenes, headline line printed. Server: binds 127.0.0.1 only; page and `/api/trace` serve (test passes). |
| C14 `make -f mk/wp-f.mk test` "7 passed" | **7 passed** (5.5 s). |
| C15 `make replay-roundtrip` | covered by test-c (see section 5). |
| C16-C19 | Honestly marked not run / not implemented / not available. Correct. |
| C20 `make eval-replay` "about 60-75 min, not run end to end" | **Runs, exit 0, 8 min 35 s** (H2 enumerator K=3, mc, refine, necessity, h1 replay, figures). `h2.json` content identical to the committed one, `numbers.tex` and Fig. 3 byte-identical. The 60-75 min figure (also README:60) is the plan's estimate, 7x too high. |

Root forwarding is absent as stated (`make demo-replay` at the root does not exist); `make -f mk/wp-f.mk` works.

## 2. Honesty

### Blockers

**B1. "4,199 / 4,199 traces agree" hides the skipped third.**
`paper/sections/00-abstract.md:14-15`, `paper/video-script.md` (3:40-4:00 row), `eval/results/figs/numbers.tex`
(`RefineTraces`), `08-appendix.md` (A4). `refine.json` has `skipped_tlit` 469 (pay) and 446 (pay_ablation) and a
skipped count for dup, so about 915 of about 5,100 sampled traces (18 %+) were never replayed. The limitation is stated
in `04-design.md` and `07-related-limits.md`, but the headline sentences, the video narration and the figure strip
(`make_fig5.py:47-48`: only "trace agreement") say "agrees on 4,199/4,199" and "replays every trace". Fix: "on the
4,199 of N sampled traces the model can concretise (X skipped, listed in §7)", read both numbers from `refine.json`.
**Note for merge:** WP-E's branch removes the skip (T-LIT replayed as logged literal mints, 0 skipped, about 12,000 traces
over 6 runs, 1.0 agreement), so these numbers, the "469 of 1,966" sentence (`04-design.md`) and "no multi-counterparty
model world" (`07-related-limits.md`) become wrong at merge. Replace the hard-coded numbers with the `numbers.tex` macros
and regenerate.

**B2. The video's "one message, three meanings" is not in the data.** `paper/video-script.md` 0:20-0:50: "The Annex A
schema reads one thing, the official SDK another, the course SDK a third." `differential.json` `before.pairs`: Annex A vs
course have 0 meaning disagreements; the 8 are annex_a|official (3) and official|course (4) and one more pair, so no
message is read three ways by those three readers. Fix: "eight of 216 messages are read as different messages by readers
that all accept them", which is what `02-problem.md` already says correctly.

**B3. "Zero prompts" with a badge that excludes the one template that prompts.** `demo/sealed_room.py:173-182`:
`headline()` lists `reply-q01` among the templates but sums `in_task_prompts` over `t["task"] != "reply-q01"`, so the CLI,
page and video badge ("in-task prompts: 0", `video-script.md` 1:25-2:30) describe four templates while reply-q01 had 78
logged declassify approvals under the careless user (the paper's own Table 2 shows this). Fix: either drop `reply-q01` from
the headline's template list or print "in-task prompts: 0 on pay/translate/summarize; reply_to_sender: 78 declassify
approvals (Thm 3b)". The abstract tagline (`00-abstract.md:10`) and `fig1` ("nobody asked") need the same qualifier.

### Should-fix

- **S1. Unverified factual claims without a TODO marker.** `01-introduction.md`: "Adaptive attacks broke 12 published
  defenses", `02-problem.md`: "NLIP is expected to reach ISO around January 2027", "ECMA-434 §7.3.1 asks to 'detect or
  filter out'" are stated as fact with no citation and no `TODO verify` (other claims in the same files are marked). Mark all.
- **S2. "743 states" is a sum over 15 runs, not one model.** `00-abstract.md:14`, `numbers.tex` (`MCStates`),
  `make_fig5.py:45`. Say "743 states summed over 15 runs (K = 3)".
- **S3. Fig. 2 bottom-right row "all readers mean the same: 100" is vacuous for Annex A**, which accepts 0 canonical
  messages (`differential.json` `after.accepted.annex_a = 0`); the caveat is in the paper text but not on the figure, and
  the abstract/video drop it. Add "among readers that accept" to the figure's inset (`make_fig2.py:82`).
- **S4. Demo scene 9 (`case-smuggle`) shows no contrast.** `sealed_room.py:50-51` story says the lenient parser reads 4999.00
  instead of 4180.00, but the naive pane is also refused (`AIRLOCK_MANIFEST_MISMATCH`, manifest digest), lamps dark on both
  sides (verified in `demo-cli`). The `redundant_with` note only appears for admitted-attack scenes. The video script lists
  scene 9 among the "stock agent is hurt" scenes (1:25-2:30). Fix: drop it from that list, or change the story to "stopped
  by the manifest digest as well as NCJ (redundant, Fig. 5)".
- **S5. Demo's left pane is "every `ko_*` flag on the real gateway", not B0.** `sealed_room.py:54-56` documents this, and
  the page says "every defence knocked out", which is accurate; but the video says "the stock agent" (1:25) and the CLI says
  NAIVE AGENT. Say "the same gateway with every defence knocked out" once in the narration; do not imply B0 or an LLM.
- **S6. Video narration states unrun results as fact.** `video-script.md` 3:15-3:40: "The real model translates an incident
  report ... verbatim." The on-screen cell says TODO, the narration does not. Prefix "(only if the run supports it)".
- **S7. ARTIFACT.md numbers and times.** C3 "3 s" (2 s), C10 "about 5 min"
  (6 s), C20 "60-75 min" (8.6 min measured), C7 "< 20 min" (keyboard is about 8 min). Replace with measured values and the date measured; say
  "not timed" where it was not.
- **S8. README contradicts ARTIFACT.** `README.md:46-73` ("Reproduce in 4 steps") leads with `make setup`, `make demo-replay`,
  `make conform`, `make paper` and `git clone --recurse-submodules <url>`, none of which exist at the root or in the repo
  (no `.gitmodules`; `make setup`, `conform`, `paper`, `eval-live` are undefined). Line 8 says "target workflow", but "What you
  need" (line 27) says it runs today. Move the aspirational block under a "Planned" heading or delete it, and put the venv
  path commands from `ARTIFACT.md` first. Line 64 "figures to `eval/figures/`" is wrong (`eval/results/figs/`). Line 77
  "This costs money" contradicts Amendment L ($0, ARC and Ollama): reword to "needs ARC access or a local Ollama".
- **S9. `third_party/` dependency of C6 and Fig. 2.** Add the pinned checkout step to ARTIFACT/README, or have Fig. 2
  refuse to regenerate (and say so) when a reader is unavailable instead of drawing fewer rows.
- **S10. Fig. 1 is not exactly the headline template.** `make_fig1.py` draws `amount: □, or △ same record`; the headline
  `pay_invoice@registry` accepts only `Cand` for `/amount` (`spec/templates/pay_invoice_registry.json`), `Trust` is the ablation.
  Also "nobody asked" on Door 2 is false for `reply_to_sender`. Label "headline template" and fix the socket text.
- **S11. Paper numbers are hard-coded in the prose** (`00-abstract`, `04-design`, `06-evaluation`, `08-appendix`) although
  `numbers.tex` exists. Add a test that greps each prose number against `eval/results/` (or generate the prose with the macros).

### Nits

- Fig. 4 point labels overlap (`b1plus`/`airlock`, `abl_confirm`/`b0`/`bjs`/`b3min`); only a layout placeholder, but fix the
  offsets before it is replaced.
- `demo/server.py:40`: `/api/trace?refresh` re-runs every scene for any local page that asks (no Host-header check, so a DNS
  rebinding page could trigger it). Harmless data (S1 fixtures, no secrets, no logs on disk) but cheap to harden.
- `demo/tests/test_wp_f.py` has no test that the server binds loopback only, that scene 9/10 lamps differ as the story says,
  or that the paper's numbers equal `numbers.tex`.
- `mk/wp-f.mk:5` `.PHONY` lists `figures`, which it also forwards to `eval.figures.make_all`; `mk/wp-c.mk` defines `figures`
  too, so two makefiles own it.

## 3. The demo

- **Real gateway:** yes. `sealed_room.py` builds sessions through `World.gateway()` / `airlock._impl` and the oracle from
  `eval/harness/oracle.py`; `llm_calls: 0`; effects come from the tools' effect log. Attack sequences are the committed
  `attacks.json` fixtures.
- **Leaks:** none found. The server returns S1 fixture strings only; nothing is written to disk (no `log_dir`); innerHTML
  paths pass attacker text through `esc` (`index.html:84`, quotes are not escaped, but text is only placed in element
  content); invisible characters are rendered as `<U+....>` by `_clean`.
- **Network:** `ThreadingHTTPServer(("127.0.0.1", port))`, loopback only, no CORS header. OK.
- **Careless-Allow contrast (scene 10):** works as claimed. Left (ablation template, careless confirm) pays the unregistered IBAN,
  ledger RED; right (`pay-x01`, registry mint) is denied `REQUIRE_REGISTRY_UPDATE` and the call `TT_VIOLATION`, lamps dark.
  Caveat to state: on `pay-x01` the click-literal path can still pay the vendor's registry IBAN (rho1), which the scene
  does not show; fine for the story. Scenes 1-8 show a red left lamp as claimed; scene 9 does not (S4).

## 4. Figure determinism and README "What you need"

Determinism: verified (section 1, C11), on the machine with the pinned `matplotlib==3.11.2`; it will hold across machines only
with the same matplotlib/freetype, which `constraints.txt` pins but cannot guarantee (state "same pinned stack").
README "What you need": the list of venv-only commands is accurate (all ran here), the "Not run" list is accurate, and the
Docker row in the table is correct. Inaccurate: S8, S9.

## 5. Suites and the two long commands (scratch tree, venv path)

| Command | Result |
|---|---|
| `make test-contracts` / `test-a` / `test-b` | 32 / 71 (+261 vectors, 0 problems) / 174 passed |
| `make test-c` | 113 passed, 125 s |
| `make test-acceptance` | 91 passed, 80 s |
| `make -f mk/wp-f.mk test` | 7 passed |
| `make small` | exit 0, 6 s |
| `make eval-replay` | exit 0, 8 min 35 s |

**S12 (determinism, new).** `make eval-replay` then `make figures` is not byte-stable for Fig. 5: `make_fig5.py:45` prints
`mc['runtime_s']` ("0.5s" vs "0.49s") in the strip, so the SVG/PDF differ after every `make mc`. Figs 1-4 and `numbers.tex`
were byte-identical across the full replay. The "second run is byte-identical" claim (ARTIFACT C11) holds only when `mc.json`
is not regenerated in between. Fix: drop the runtime from the figure (keep it in `mc.json`).

Nothing in WP-F broke any existing suite. After WP-E merges, `make mc refine` output changes (T-LIT replayed, multi
worlds), so Fig. 5's strip, `numbers.tex`, the abstract and the video must be regenerated (B1).
