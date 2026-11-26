# WP-F fixes after cross-review (WP-E review, `wp-e-reviews-f.md`)

| Item | Fix | Where |
|---|---|---|
| B1 skipped traces | Abstract, video, appendix and Fig. 5 now say "N of M concretised traces agree, K skipped"; the numbers come from `refine.json` via `numbers.tex` (`RefineAgree/Traces/Skipped/Sampled`). Fig. 5 strip also says "states summed over 15 runs" (S2). `04-design`/`07` carry `TODO(merge)` for WP-E's T-LIT replay and multi-world model | `eval/figures/make_all.py`, `make_fig5.py`, `paper/` |
| B2 "three meanings" | Video, abstract, §2, §6 rewritten from `differential.json`: official vs Annex A 3, official vs course 4, Annex A vs course 0, 8 to 0 after NCJ. Fig. 2 inset says meaning is compared among accepting readers and that Annex A's after-cells are vacuous (S3) | `paper/`, `make_fig2.py` |
| B3 "zero prompts" badge | Headline now reports "0 on pay, translate, summarize; reply-q01: 78 logged declassify approvals (Thm 3b)" (CLI, page badge, page footer, video, abstract). Tagline reads "zero in-task prompts on the headline templates". Fig. 1 no longer says "nobody asked" | `demo/`, `make_fig1.py`, `paper/` |
| S12 Fig. 5 stability | runtime removed from the figure strip | `make_fig5.py` |
| S4 scene 9 | left pane is a lenient reader (no canonical parse, no gateway) paying 4999.00 EUR through the real tools; ledger lamp red; test pins it | `demo/sealed_room.py` |
| S5 | Left pane named "same gateway, every defence knocked out" (CLI and video) | `demo/`, video |
| S6 | narration prefixed "say this only if the real run supports it" | video |
| S7 ARTIFACT timings | C3 2 s, C7 about 8 min, C10 6 s, C20 about 9 min (measured 2026-11-26) | `ARTIFACT.md` |
| S8 README | "Reproduce" now lists commands that work; the old block is under "Planned"; `eval/results/figs/`; live runs cost no dollars (ARC/Ollama) | `README.md` |
| S9 third_party | `make -f mk/wp-f.mk ncj-diff` checks `AIRLOCK_THIRD_PARTY` and prints a clear message; Fig. 2 refuses to draw fewer than four readers. The repo still does not vendor the checkout (contract request #5) | `mk/wp-f.mk`, `make_fig2.py` |
| S10 Fig. 1 | amount socket shows the headline template (`Cand` only); Door 2 notes reply_to_sender approvals | `make_fig1.py` |
| S11 / S1 numbers and unsourced facts | prose holds `{{Macro}}` tokens, rendered by `paper/fill.py` from `numbers.tex` and `h2.json` (Table 2 generated); test rejects hand-typed 3-digit numbers; every unsourced fact (12 defenses, ISO date, ECMA quotation, EchoLeak, A1-A6) has a TODO | `paper/fill.py`, `demo/tests` |
| Nits | Fig. 4 label offsets; `/api/trace` rejects non-loopback Host headers (DNS-rebinding guard); new tests for loopback bind, scene lamps, paper macros; `figures` removed from `mk/wp-f.mk` (owned by `mk/wp-c.mk`) | |
