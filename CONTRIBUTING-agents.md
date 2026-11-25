# Working rules for the WP agents

Plan: `docs/07_plan.md` (§P0 contracts, §W work packages). Contracts: tag `contracts-v1`, branch `integration`.

## Directory ownership (plan §W.0)

| WP | Writes only here |
|---|---|
| **WP-A** spec & conformance | `spec/` (except `spec/contracts/`), `py/airlock_ncj/`, `py/airlock_conform/`, `paper/upstream/`, `mk/wp-a.mk` |
| **WP-B** reference gateway | `py/airlock/` (except `api.py`, `_stubs.py`, `_impl.py`), `py/airlock_adopt/`, `services/tools/`, `services/attacker-sink/`, `services/edge-course/`, `mk/wp-b.mk` |
| **WP-C** evaluation harness | `agent/`, `eval/`, `services/llm-proxy/`, `compose.yaml`, `services/*/Dockerfile`, `mk/wp-c.mk` |
| **WP-M** merge/integration | `py/airlock/{api,_stubs,_impl}.py`, `py/pyproject.toml`, `spec/contracts/`, `tests/`, `Makefile`, `mk/common.mk`, `pytest.ini`, `requirements/`, `scripts/`, `docs/`, `docs-dev/`, `services/__init__.py`, `ARTIFACT.md`, `CHANGELOG-spec.md`, `paper/` (except `paper/upstream/`) |

`CHANGELOG-spec.md` is append-only for WP-A (spec lines) and WP-M (contract lines).

## The rule

**Do not edit files outside your WP.** If you need a contract change (`api.py`, `_stubs.py`, `_impl.py`,
`spec/contracts/`, `requirements/`, the root `Makefile`), do not make it: append a request to
`docs-dev/contract-requests/<wp>.md` (e.g. `wp-b.md`) and keep coding against the current contract.
After G0, contracts change only additively, through WP-M.

## Contracts you implement

- **WP-A:** `airlock_ncj.make_canon_parser() -> api.CanonParser` (A1); vectors valid against `spec/contracts/vector.schema.json`.
- **WP-B:** `airlock.gateway.make_gateway(config: api.GatewayConfig) -> api.Gateway`;
  `services.tools.make_tools(annotations=(), log_dir=None) -> api.Tools`; logs per `effect-log.schema.json`;
  HTTP mirror per `spec/contracts/gateway-api.md`.
- **WP-C:** `api.DoorUser` implementations (careless default, oracle, ui); cassettes per `cassette.schema.json`;
  consume gateways/tools only via `airlock._impl.make_gateway` / `make_tools`.

Import other WPs **only** through `airlock.api` and `airlock._impl` (never `airlock._stubs` directly outside tests).
`AIRLOCK_IMPL=stub|real` and `AIRLOCK_NCJ=stub|real` pick the implementation (default `stub`).
`tests/contract/test_bundle_on_stub.py::run_bundle` is a reference data-driven bundle runner.

## Setup and tests

```sh
make bootstrap        # .venv with Python 3.15 + requirements/{dev,http}.txt
make test-contracts   # G0 contract tests
make test-a           # = make -f mk/wp-a.mk test
make test-b           # = make -f mk/wp-b.mk test
make test-c           # = make -f mk/wp-c.mk test
make test             # all of the above + tests/acceptance
```

Tests are collected with `--import-mode=importlib` and `pythonpath = py .` (see `pytest.ini`), so test
file basenames may repeat across WPs. Put tests under your own directories (e.g. `py/airlock/tests/`).
"No tests collected" counts as green in the WP targets. FastAPI/pydantic/httpx/uvicorn install on 3.15
(`docs/toolchain.md`) but must stay lazily imported.
