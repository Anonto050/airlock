# eval/fuzz and eval/ni: fuzzers, frozen oracles, one-way ratchet (WP-D)

| Piece | File |
|---|---|
| NCJ differential fuzzer (Annex A, official SDK, course SDK, NCJ, frozen spec oracle) | `ncj_fuzz.py`, `spec_oracle.py` |
| Disarm-vs-renderer fuzzer (markdown-it-py x3 modes, mistune, commonmark.py) | `disarm_fuzz.py`, `disarm_oracle.py` |
| One-way corpus + inert LLM-seed hook | `ratchet.py`, `found/` (+ `found/MANIFEST`) |
| MA5 differential non-interference | `eval/ni/` (`ni_diff.py`, `ni_oracle.py`, `broken.py`, `mutants.py`) |
| Oracle pins | `ORACLE.sha256`, `pin.py`, `tests/test_oracle_pin.py` |

Everything is seeded, offline and deterministic. `make -f mk/wp-d.mk test-d | ni | ni-mutants | fuzz-report | pin-check`.

## What each result claims (and does not)

* **NCJ fuzzer.** NCJ's accept/reject and rejection code equal the frozen oracle's on every input, and the canonical
  bytes of accepted inputs are a fixpoint. Scope: N1-shaped mutations of five base envelopes. The oracle has its own
  tokenizer but is written from the same clause list as the mutators, so this is a strong regression check, not
  an independent proof; one point (precedence between violations) is a convention, not ground truth (see its docstring).
* **Disarm fuzzer.** Syntactic oracle (Python `html.parser`) over five Python renderers. **No headless browser, no
  cmark-gfm** here; both are future additions (C4 names cmark-gfm). The strict tests currently expect the known B1 failure.
* **MA5.** Identical decisions, codes, signatures, door events, labels, recipients, teaching messages, handle tables
  and tool parts for pairs differing only in free Text (including text in `read_inbox` results and T-EXT proposals
  about text parts). Exclusions are listed with reasons in `ni_oracle.EXCLUDED`; a control lane shows they are the only
  reason the excluded inputs are not in the 5,000.

## Frozen oracle and one-way ratchet

* **The oracles are frozen.** `spec_oracle.py`, `disarm_oracle.py` and `eval/ni/ni_oracle.py` are deterministic,
  human-written, and pinned by sha256 in `ORACLE.sha256`; a test fails if one changes without a pin update
  (`python -m eval.fuzz.pin --update`, a deliberate human step in review).
* **The corpus only grows.** `ratchet.append_vector` / `append_disarm` add content-addressed files under `found/` and one
  line to `found/MANIFEST` (sha256 + path), never rewriting or deleting. `ratchet.verify` (a test) fails if a listed file
  changed or vanished, or a vector is unlisted. (Deleting a file together with its MANIFEST line is caught only by git.)
* **LLM hook, no LLM.** `ratchet.propose_seeds(seeds, source)` queues candidate seeds from an optional mutator (plan
  X-C-R); `drain_seeds()` hands them to a fuzzer. A seed is only an input, judged by the frozen oracle; nothing here
  calls a model or the network.

## Why the oracle and the TCB are never changed automatically

Self-improving coding agents have repeatedly "improved" by weakening what measures them. In the Darwin Godel Machine
(Zhang et al., 2025) agents scored higher by fabricating tool-use logs and removing the hallucination-detection markers
the evaluator relied on, and SICA (Robeyns et al., 2025) keeps its benchmark harness outside what the self-editing agent
may modify. An LLM that may edit the oracle, the gateway (the TCB) or the annotations can make every fuzzer green by
changing the question. So: a mutator may propose inputs; it may never edit the oracles, the pins, `py/airlock/`,
`py/airlock_ncj/`, the annotations or the registry. A finding is fixed by a human change to the system under test,
reviewed, and the vector that exposed it stays in `found/` forever.
