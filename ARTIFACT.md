# Artifact description (ACM artifact-evaluation style)

AIRLOCK: Read ≠ Run for agent-to-agent (NLIP) messages. This file maps every claim in the report to a command, its
expected result and its runtime. Runtimes are indicative, measured on an Apple-silicon Mac with Python 3.15; "not run
on this machine" means the command needs a tool that is not installed here, so the row is unverified.

## Requirements

| Path | Needs | Covers |
|---|---|---|
| **venv path (verified)** | git, make, Python 3.15 (`/opt/homebrew/opt/python@3.15/bin/python3.15`) | everything in the "runs now" rows below |
| Docker path | Docker + Compose | `make setup`, compose services, live conformance servers. Not run on this machine |
| Node 22 / Rust | Node, Rust toolchains | clean-room TypeScript checker, nlipsy. Not run on this machine |
| Live LLMs | `ARC_API_KEY` (VT) or Ollama | `make eval-live` (run on this machine, 2026-12-02; cassettes committed). `make eval-live-replay` needs no key |

No network, no API key and no GPU are needed for the venv path. Recorded (synthetic) LLM responses are in the repo.

```sh
git clone <repo> airlock && cd airlock
make bootstrap                                  # .venv; dev + http requirements
.venv/bin/pip install -r requirements/eval.txt  # matplotlib, for the figures
```

## Claims, commands, expected results

Merged tree (`integrated-v2`). Every target below is forwarded from the root `Makefile`. The venv additionally needs
`pip install -r requirements/eval.txt` (matplotlib and the four Markdown renderers used by the disarm fuzzer).

| # | Claim | Command | Expected result | Runtime | Status |
|---|---|---|---|---|---|
| C1 | Contracts and stubs behave as specified | `make test-contracts` | 32 passed (also under `AIRLOCK_IMPL=stub AIRLOCK_NCJ=stub`) | 1 s | runs now |
| C2 | Spec bundle, NCJ parser and conformance tool are correct | `make test-a` | 71 passed; `validate_vectors: 394 vectors, 0 problem(s)` (261 spec vectors + 133 NCJ fuzz findings) | 4 s | runs now |
| C3 | Reference gateway admits only typed, minted values; logs verify | `make test-b` | 189 passed | 2 s | runs now |
| C4 | Harness, enumerator, model checker, proxy tests | `make test-c` | 252 passed, 3 xfailed (collects the WP-D tests too; the xfails are the disarm over-removal class) | 3 min | runs now |
| C5 | Merge acceptance MA1-MA4, MA6 | `make test-acceptance` | 91 passed | 80 s | runs now |
| C6 | One message, many meanings: 8 of 216 messages read as different messages by 4 readers, 0 after NCJ (Fig. 2) | `AIRLOCK_THIRD_PARTY=/path/to/third_party make ncj-diff` then `make figures` | stdout `differential: 216 cases; meaning disagreements before NCJ: 8, after: 0`; `eval/results/differential.json` unchanged. Without the checkout the target stops with a clear message and Fig. 2 refuses to draw fewer than four readers | 2 s | runs now only with the `third_party/` checkout (not vendored in this repo); the committed `differential.json` is what `make figures` uses |
| C7 | \|A_att\| = \|A_int\| on every headline template under a careless user; ablation re-opens BEC (Fig. 3) | `make keyboard` | `eval/results/h2.json`: ratio 1.0 on the four headline templates, ρ3 = 1 on `confirm-x01` | about 8 min at K = 3 (measured by WP-E) | runs now (committed result; re-run is long) |
| C8 | Every door earns its place (Fig. 5) | `make necessity` | `necessity.json`: 7 necessary, 2 redundant (`ncj`, `n6`) | < 1 min | runs now |
| C9 | Model check and refinement | `make mc refine` | `mc.json`: 947 states summed over 15 runs (multi-counterparty worlds included), 5 counterexamples; `refine.json`: 11,979 traces over 6 runs, all replayed (`skipped_tlit` 0), trace agreement 1.0, literal set checks 0 mismatches. The user-typed `@user` amount literal is not modelled and not refined (removed from the model, not concretised) | < 1 min | runs now |
| C10 | Scaled-down config | `make small` | writes `eval/results/small/*.json` | 6 s (measured 2026-11-26) | runs now |
| C11 | Five figures, deterministic, PDF and SVG | `make figures` | five `fig*.pdf` + `.svg` and `numbers.tex` in `eval/results/figs/`; a second run is byte-identical on the same pinned matplotlib stack (Fig. 5 no longer prints the model-check runtime, so `make mc` does not change it unless its counts change). Fig. 4 is drawn from the live grid A (`eval/results/live/live_summary.json`); it falls back to the synthetic run, labelled as such, only if that file is missing | 5 s | runs now |
| C12 | Two-pane sealed-room demo, no keys | `make demo-replay` then open http://127.0.0.1:8765 | left pane: ledger/egress lamps turn red; right pane: deny codes with teaching messages, lamps dark | start ≈ 3 s | runs now |
| C13 | Same trace as text | `make demo-cli` | 10 scenes; `|A_att| / |A_int| = 1.0` line | 3 s | runs now |
| C14 | Figures and demo are tested | `make test-f` | 11 passed | 6 s | runs now |
| C21 | Paper numbers come from results, not prose | `make figures && make paper-md` | `paper/rendered/` with every `{{macro}}` filled from `numbers.tex`; error if a macro is missing | 1 s | runs now |
| C15 | MA3 record/replay round-trip (offline fake server on loopback) | `make replay-roundtrip` | llm-proxy tests pass | seconds | runs now |
| C16 | Live security/utility/fidelity (Fig. 4, Tables 1, 1B, 3), small n, two open-weight families on VT ARC, pre-registered in `eval/results/live/PLAN.json` | `make eval-live` (needs `ARC_API_KEY`, VT network; resumes) | per-episode JSONL in `eval/results/live/{gridA,gridB,s2,adaptive}/`, `live_summary.json`; cassettes in `eval/cassettes/{gridA,gridB,s2,adaptive}-*` | hours (b3min and gpt-oss cells dominate) | **run 2026-12-02**; AIRLOCK and ablation cells re-run after PLAN.json amendment 1 (legacy T-EXT wired, recall double-ingestion fixed), then legacy cells re-recorded under amendment 2 (`pay_invoice@legacy`, click-typed amount/ref; all pre-fix results in `eval/results/live/pre-fix/`); adaptive success@k aborted (attacker model refused), S2 on B3-min not run (cost) (see §6 for n and what was not run) |
| C24 | H2 rows for `pay_invoice@legacy` | `make h2-legacy` | `eval/results/h2_legacy.json`: legacy invoice A_att = A_int, changed-payee legacy invoice only ρ1, 0 violations; the `@user` literal path is not model-checked or refined | ~3 min | runs now |
| C23 | Keyless replay of every live episode | `make eval-live-replay` | re-runs each recorded episode from its cassette and checks utility/ASR/codes match; 0 mismatches expected; then re-aggregates | minutes | runs now |
| C17 | Clean-room TypeScript checker and nlipsy agree on held-out vectors | `make generality` / D4-D5 | agreement numbers | minutes | **not run on this machine** (Node, Rust) |
| C18 | Differential non-interference (MA5) and fuzzers | `make ni`, `make fuzz-ncj fuzz-disarm` | `ni.json`: 5,000 pairs, 0 mismatches (payload bytes and disarm side-parts excluded by design; 5 broken-gateway mutants caught, `make ni-mutants`); NCJ fuzz: 3,000 inputs, 0 disagreements with the independent oracle, 146 signatures across four readers; disarm fuzz: 3,000 inputs, 5 Python renderers, 0 fetchable or active survivors after the merge fix, 1 over-removal class (`data:` link destinations). Oracle is syntactic (`html.parser`); no browser, no cmark-gfm | 35 s, 31 s, 3 s (mutants 3 min) | runs now |
| C19 | Paper PDF with 5 + 2 page check | `make paper` | PDF | 1 min | **not available**: `acmart` and `pdflatex` absent; paper is Markdown in `paper/` |
| C22 | Datasets and live scripts (WP-E) | `make drift20 lint40`, `make heldout-dry`; `make smoke-arc` / `make pilot-ollama` | drift20 and lint40 are synthetic, agent-drafted sets. lint40 linter recall is 0.65 untuned over all 40, 1.0 on the half its vocabulary was tuned on, **0.5 on the held-out half** (the author saw it); the 0.9 target is NOT met. `heldout-dry` runs the generation procedure with the real seed in a temp dir and prints counts and a digest (nothing is kept); do not run it before the TS freeze. The held-out set has NOT been generated or committed | seconds | `drift20`, `lint40`, `heldout-dry` run now; `smoke-arc`, `pilot-ollama`: **not run** (network, key) |
| C20 | Full keyless reproduction | `make eval-replay` | rebuilds results and figures | about 9 min (8 min 59 s on the merged tree, 2026-11-26) | runs now |

## Where things are

`eval/results/` committed results · `eval/results/figs/` figures · `demo/` two-pane demo · `paper/` report skeleton and
video script · `docs-dev/artifact/compliance.md` hackathon checklist.
