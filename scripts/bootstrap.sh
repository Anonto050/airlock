#!/usr/bin/env bash
# Create .venv and install the pinned dependencies (requirements/{dev,http,eval}.txt).
# Python: $PYTHON if set, else the newest of python3.15, 3.14, 3.13, 3.12 on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/find_python.sh
PY="$(find_python)" || { echo "bootstrap: failed" >&2; exit 1; }
echo "bootstrap: using $PY ($("$PY" -V 2>&1))"

[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements/dev.txt -r requirements/http.txt -r requirements/eval.txt
.venv/bin/python -c "import jsonschema, hypothesis, matplotlib; print('bootstrap ok')"
