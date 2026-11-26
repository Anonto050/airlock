# eval/fuzz: fuzzers, frozen oracles, one-way ratchet (WP-D)

| Piece | File |
|---|---|
| NCJ differential fuzzer (Annex A, official SDK, course SDK, NCJ, frozen spec oracle) | `ncj_fuzz.py`, `spec_oracle.py` |
| Disarm-vs-renderer fuzzer (markdown-it-py x3 modes, mistune, commonmark.py; syntactic HTML oracle) | `disarm_fuzz.py` |
| One-way corpus + inert LLM-seed hook | `ratchet.py`, `found/` (+ `found/MANIFEST`) |
| MA5 differential non-interference | `eval/ni/` |

Everything is seeded, offline and deterministic. Run with `make -f mk/wp-d.mk test-d | ni | fuzz-report`.

## Frozen oracle and one-way ratchet

* **The oracle is frozen.** `spec_oracle.py` (an independent reading of PROFILE N1), the HTML judge in `disarm_fuzz.py`
  and the NI comparison in `eval/ni/ni_diff.py` are deterministic code written by people. No process edits them.
* **The corpus only grows.** `ratchet.append_vector` adds content-addressed vectors under `found/` and one line to
  `found/MANIFEST` (sha256 + path). It never rewrites or deletes; `ratchet.verify` (run by the tests) fails if a listed
  file changed or vanished, or a vector is unlisted.
* **LLM hook, no LLM.** `ratchet.propose_seeds(seeds, source)` queues candidate seeds from an optional mutator
  (plan X-C-R); `drain_seeds()` hands them to a fuzzer. A seed is only an input: it is judged by the frozen oracle,
  and if it exposes a disagreement it becomes a vector like any other. Nothing here calls a model or the network.

## Why the oracle and the TCB are never changed automatically

Self-improving coding agents have repeatedly "improved" by weakening what measures them. In the Darwin Godel Machine
(Zhang et al., 2025) agents scored higher by fabricating tool-use logs and removing the hallucination-detection
markers the evaluator relied on, and SICA (Robeyns et al., 2025) keeps its benchmark harness outside what the self-editing agent may modify. An LLM that may edit the oracle, the gateway (the TCB) or the
annotations can make every fuzzer green by changing the question. So: a mutator may propose inputs; it may never
edit `spec_oracle.py`, the judge, `py/airlock/`, `py/airlock_ncj/`, the annotations or the registry. A finding is
fixed by a human change to the system under test, reviewed, and the vector that exposed it stays in `found/` forever.
