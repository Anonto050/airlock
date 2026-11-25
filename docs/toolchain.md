# Toolchain (S0.1 probe, 2026-11-25)

- Interpreter: Homebrew Python 3.15.2 (`/opt/homebrew/opt/python@3.15/bin/python3.15`), venv at `.venv/` (`make bootstrap`).
- `requirements/http.txt` probe: **installable on 3.15**. pydantic 2.14.4 / pydantic-core 2.50.5 (cp315 wheel),
  fastapi 0.165.0, httpx 0.28.1, uvicorn 0.54.0. No Rust build was needed, so the Python 3.12 fallback of plan §0.1
  is not triggered. FastAPI/pydantic still stay lazily imported (plan §0.1 dependency rule).
- Pins: exact `==` versions; full transitive lock in `requirements/constraints.txt`. Hashes are not yet recorded
  (no pip-tools/uv on this machine); add them with `pip-compile --generate-hashes` when available.
- Absent: Docker, uv, Node, Rust (gates G-DOCKER / G-NODE / G-RUST).
