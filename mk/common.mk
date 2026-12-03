# Owner: WP-M. Included by every mk/wp-*.mk. Exit code 5 (no tests collected) counts as green.
PY ?= .venv/bin/python
export PYTHONPATH := py:.
# Merge (M1) flipped the defaults to the real implementations; AIRLOCK_IMPL=stub / AIRLOCK_NCJ=stub still select the stubs.
export AIRLOCK_IMPL ?= real
export AIRLOCK_NCJ ?= real
PYTEST = sh -c '$(PY) -m pytest -q "$$@"; rc=$$?; [ $$rc -eq 5 ] && exit 0 || exit $$rc' pytest
