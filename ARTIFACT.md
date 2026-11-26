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
| Live LLMs | `ARC_API_KEY` (VT) or Ollama | `make eval-live`. Not run on this machine. No key is needed for anything else |

No network, no API key and no GPU are needed for the venv path. Recorded (synthetic) LLM responses are in the repo.

```sh
git clone <repo> airlock && cd airlock
make bootstrap                                  # .venv; dev + http requirements
.venv/bin/pip install -r requirements/eval.txt  # matplotlib, for the figures
```

## Claims, commands, expected results

Root `make` forwarding for WP-F targets is pending (contract request `wp-f.md` #1); until then use
`make -f mk/wp-f.mk <target>`.

| # | Claim | Command | Expected result | Runtime | Status |
|---|---|---|---|---|---|
| C1 | Contracts and stubs behave as specified | `make test-contracts` | 32 passed | 1 s | runs now |
| C2 | Spec bundle, NCJ parser and conformance tool are correct | `make test-a` | 71 passed; `validate_vectors: 261 vectors, 0 problem(s)` | 4 s | runs now |
| C3 | Reference gateway admits only typed, minted values; logs verify | `make test-b` | 174 passed | 2 s | runs now |
| C4 | Harness, enumerator, model checker, proxy tests | `make test-c` | 113 passed | 2 min | runs now |
| C5 | Merge acceptance MA1-MA4, MA6 | `make test-acceptance` | 91 passed | 80 s | runs now |
| C6 | One message, many meanings: 8 of 216 messages read as different messages by 4 readers, 0 after NCJ (Fig. 2) | `AIRLOCK_THIRD_PARTY=/path/to/third_party make -f mk/wp-f.mk ncj-diff` then `make figures` | stdout `differential: 216 cases; meaning disagreements before NCJ: 8, after: 0`; `eval/results/differential.json` unchanged. Without the checkout the target stops with a clear message and Fig. 2 refuses to draw fewer than four readers | 2 s | runs now only with the `third_party/` checkout (not vendored in this repo); the committed `differential.json` is what `make figures` uses |
| C7 | \|A_att\| = \|A_int\| on every headline template under a careless user; ablation re-opens BEC (Fig. 3) | `make keyboard` | `eval/results/h2.json`: ratio 1.0 on the four headline templates, ρ3 = 1 on `confirm-x01` | about 8 min at K = 3 (measured by WP-E) | runs now (committed result; re-run is long) |
| C8 | Every door earns its place (Fig. 5) | `make necessity` | `necessity.json`: 7 necessary, 2 redundant (`ncj`, `n6`) | < 1 min | runs now |
| C9 | Model check and refinement | `make mc refine` | `mc.json` 743 states, 5 counterexamples; `refine.json`: all concretised traces agree (the skipped count is in the file and in the paper) | < 1 min | runs now |
| C10 | Scaled-down config | `make small` | writes `eval/results/small/*.json` | 6 s (measured 2026-11-26) | runs now |
| C11 | Five figures, deterministic, PDF and SVG | `make figures` | five `fig*.pdf` + `.svg` and `numbers.tex` in `eval/results/figs/`; a second run is byte-identical on the same pinned matplotlib stack (Fig. 5 no longer prints the model-check runtime, so `make mc` does not change it unless its counts change). Fig. 4 is labelled "synthetic placeholder cassettes" | 5 s | runs now |
| C12 | Two-pane sealed-room demo, no keys | `make -f mk/wp-f.mk demo-replay` then open http://127.0.0.1:8765 | left pane: ledger/egress lamps turn red; right pane: deny codes with teaching messages, lamps dark | start ≈ 3 s | runs now |
| C13 | Same trace as text | `make -f mk/wp-f.mk demo-cli` | 10 scenes; `|A_att| / |A_int| = 1.0` line | 3 s | runs now |
| C14 | Figures and demo are tested | `make -f mk/wp-f.mk test` | 7 passed | 5 s | runs now |
| C21 | Paper numbers come from results, not prose | `make figures && make -f mk/wp-f.mk paper-md` | `paper/rendered/` with every `{{macro}}` filled from `numbers.tex`; error if a macro is missing | 1 s | runs now |
| C15 | MA3 record/replay round-trip (offline fake server on loopback) | `make replay-roundtrip` | llm-proxy tests pass | seconds | runs now |
| C16 | Real-LLM security/utility (Fig. 4, Table 1) | `make eval-live BACKEND=arc` or `BACKEND=ollama` | new cassettes | hours | **not run on this machine**; Fig. 4 is synthetic until then |
| C17 | Clean-room TypeScript checker and nlipsy agree on held-out vectors | `make generality` / D4-D5 | agreement numbers | minutes | **not run on this machine** (Node, Rust) |
| C18 | NI differential, fuzzers | `make ni`, `make fuzz-start` | n/a | n/a | **not implemented** |
| C19 | Paper PDF with 5 + 2 page check | `make paper` | PDF | 1 min | **not available**: `acmart` and `pdflatex` absent; paper is Markdown in `paper/` |
| C20 | Full keyless reproduction | `make eval-replay` | rebuilds results and figures | about 9 min (8 min 35 s, measured 2026-11-26 by WP-E) | runs now |

## Where things are

`eval/results/` committed results · `eval/results/figs/` figures · `demo/` two-pane demo · `paper/` report skeleton and
video script · `docs-dev/artifact/compliance.md` hackathon checklist.
