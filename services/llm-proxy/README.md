# llm-proxy (WP-C, step C1)

OpenAI-compatible record/replay proxy, stdlib only (`http.server` + `urllib`).

| env | meaning |
|---|---|
| `BACKEND` | `replay` (default), `ollama`, `arc`, `anthropic` (disabled stub, returns 501) |
| `MODE` | `record` (forward + write cassette; default) or `live` (forward only) |
| `CASSETTE_DIR` / `CASSETTE_RUN` | cassettes live in `$CASSETTE_DIR/<run>/<key hex>.json.gz`; `run` may be a comma list for reading |
| `REPLAY_SOURCE_BACKEND` / `REPLAY_SOURCE_BASE_URL` | in replay, which backend the cassettes were recorded from (part of the key) |
| `OLLAMA_BASE_URL`, `ARC_BASE_URL` | upstream base URLs (defaults `http://localhost:11434/v1`, `https://llm-api.arc.vt.edu/api/v1`) |
| `ARC_API_KEY` | read from the environment only; never written to a cassette or a log |
| `LLM_MAX_CONCURRENCY` / `LLM_MAX_TOTAL` | per-model / global semaphores (10 / 20, the ARC limits) |
| `LLM_MAX_RETRIES` | 429/503 retries; delay = body `error.retry_after_s` (else `Retry-After`, else 2^n) + jitter |
| `DROP_PARAMS` | comma list of params not sent (e.g. `seed,temperature` if L1 shows ARC rejects them) |

A replay miss returns HTTP 599 with `X-Airlock-Cassette-Miss: <key>`, and the agent aborts the run. Streaming
requests are stored as the raw SSE `data:` lines plus the reassembled response.

Run it with `PYTHONPATH=services/llm-proxy python -m llmproxy`. It listens on `PROXY_HOST:PROXY_PORT`
(default 127.0.0.1:8089). The tests in `services/llm-proxy/tests` use only a loopback fake OpenAI server and
in-process upstreams; they make no network calls.
