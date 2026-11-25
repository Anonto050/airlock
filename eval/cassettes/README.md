# eval/cassettes

Committed, gzipped LLM cassettes (plan P0.3): `<run>/<key hex>.json.gz`, key per `spec/contracts/gateway-api.md` §4.

| run | backend label | what it is |
|---|---|---|
| `synthetic/` | `replay-source` (`inproc://fake-openai/v1`) | Recorded from the deterministic fake model in `eval/harness/fake_model.py` against the **stub** gateway (handle ids are stub ids). Plumbing only: it lets `make small` and the WP-C tests replay the agent loop and every baseline keylessly. **Not an evaluation result.** Re-record after the M1 merge (`make -f mk/wp-c.mk synthetic-cassettes`), since the real gateway's handle ids and parts differ. |

Real cassettes (`pilot/`, `final/`) are recorded in Phase 4 (L2/L3) through `services/llm-proxy` with `BACKEND=arc|ollama`.
