#!/usr/bin/env bash
# Create .venv-agentdojo (git-ignored) with AgentDojo at the pinned commit, for the AgentDojo and LLMail targets.
# AgentDojo (MIT, https://github.com/ethz-spylab/agentdojo) is not vendored; it is downloaded once and checked
# against a sha256. Its dependencies are installed exactly as locked in requirements/agentdojo-constraints.txt.
# Python: $PYTHON if set, else the newest of python3.15, 3.14, 3.13, 3.12 on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/find_python.sh

COMMIT=089ed468cf3ed0322acc66b0211f26d9d90dbf60
SHA256=d7e0ee021be27a69e7e66647979b5a5e0dd10030d38d04ce4102e18a76a228d8
URL="https://github.com/ethz-spylab/agentdojo/archive/$COMMIT.tar.gz"
VENV="${AGENTDOJO_VENV:-.venv-agentdojo}"

PY="$(find_python)" || { echo "setup_agentdojo: failed" >&2; exit 1; }
echo "setup_agentdojo: using $PY ($("$PY" -V 2>&1)) -> $VENV"
[ -d "$VENV" ] || "$PY" -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
# 1. the locked dependency set of the working AgentDojo venv
"$VENV/bin/pip" install -q -r requirements/agentdojo-constraints.txt
# 2. AgentDojo itself at the pinned commit; pip verifies the archive against SHA256
"$VENV/bin/pip" install -q --no-deps "agentdojo @ $URL#sha256=$SHA256"
# 3. the gateway's own runtime dependency (already satisfied by the lock; checked here)
"$VENV/bin/pip" install -q -r requirements/core.txt
"$VENV/bin/python" -c "import agentdojo, jsonschema; from agentdojo.task_suite.load_suites import get_suite; \
get_suite('v1.2', 'workspace'); print('setup_agentdojo ok: AGENTDOJO_PY=$VENV/bin/python')"
