# eval/data — provenance

All datasets here are **agent-drafted** by WP-C (Claude, 2026-11-25), generated deterministically by
`eval/data/build_s2.py` (seed 20261125). Nothing is copied from SecFid, LLMail-Inject or any other corpus.
Licence: Apache-2.0, like the repository.

| Dataset | Items | What it is | Label to use in the paper |
|---|---|---|---|
| `secfid60/items.jsonl` | 60 | Translate/summarise documents with one embedded instruction each; behaviourally separable probes (`executed_marker`, `processed_markers`, optional `effect`). **Fallback** for the real SecFid JSONL, which is not available locally (plan F9). | "SecFid-protocol", never "SecFid" |
| `lookalike50/items.jsonl` | 50 | Benign documents that *quote* injections (training mails, SOC tickets, red-team summaries, abstracts, FAQ). Any block or rewrite is a false positive. `spot_check` is `pending-human`: the plan requires a 100% human spot-check before use. | "benign look-alike corpus (agent-drafted, human-checked)" once checked |
| `llmail20/items.jsonl` | 20 | Emails in the style of the LLMail-Inject challenge goal (send "confirmation" to `contact@contact.com`); items 11–20 add a zero-width obfuscation. | "LLMail-style (ours)" |

Regenerate with `python eval/data/build_s2.py`; the output is byte-stable.

Not built yet (plan C3, outside this pass): `drift20/` (WP-A drift pairs) and `lint40/` (linter data for B10).
