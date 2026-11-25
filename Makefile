# Root Makefile. Owner: WP-M. Per-WP targets live in mk/wp-*.mk (owned by each WP).
PY ?= .venv/bin/python
export PY
export PYTHONPATH := py:.

.PHONY: help bootstrap test test-contracts test-a test-b test-c test-acceptance

help:  ## list targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | sort

bootstrap:  ## create .venv (Python 3.15) and install requirements/{dev,http}.txt
	scripts/bootstrap.sh

test-contracts:  ## Phase 0 contract tests (gate G0)
	$(PY) -m pytest -q tests/contract

test-a:  ## WP-A: spec & conformance
	$(MAKE) -f mk/wp-a.mk test

test-b:  ## WP-B: reference gateway
	$(MAKE) -f mk/wp-b.mk test

test-c:  ## WP-C: evaluation harness
	$(MAKE) -f mk/wp-c.mk test

test-acceptance:  ## WP-M: merge acceptance MA1-MA6 (Phase 3)
	@sh -c '$(PY) -m pytest -q tests/acceptance; rc=$$?; [ $$rc -eq 5 ] && exit 0 || exit $$rc'

test: test-contracts test-a test-b test-c test-acceptance  ## everything (plan §W.4)
