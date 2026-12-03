#!/usr/bin/env bash
# Phase 0 (S0.1): create .venv with Homebrew Python 3.15 and install core+dev+http.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-/opt/homebrew/opt/python@3.15/bin/python3.15}"
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements/dev.txt -r requirements/http.txt
.venv/bin/python -c "import jsonschema, hypothesis; print('bootstrap ok')"
