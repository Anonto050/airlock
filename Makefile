# Root Makefile. Owner: WP-M. Per-WP targets live in mk/wp-*.mk (owned by each WP).
PY ?= .venv/bin/python
export PY
export AIRLOCK_IMPL ?= real
export AIRLOCK_NCJ ?= real
export PYTHONPATH := py:.

.PHONY: help bootstrap test test-contracts test-a test-b test-c test-d test-e test-f test-acceptance ncj-diff \
	small eval-replay keyboard mc refine necessity figures replay-roundtrip synthetic-cassettes s1-data s2-data \
	ni ni-small ni-mutants fuzz-ncj fuzz-disarm fuzz-report pin-check agentdojo-ws agentdojo-ws-config agentdojo-live agentdojo-live-replay llmail-transfer llmail-transfer-replay smoke-arc pilot-ollama drift20 lint40 heldout-dry heldout heldout-agreement eval-live eval-live-replay h2-legacy scope-eval untrusted-eval \
	demo demo-replay demo-cli paper mcp-eval mcp-live-replay ts-setup reproduce reproduce-full

help:  ## list targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | sort

bootstrap:  ## create .venv (Python 3.12+, newest found) and install requirements/{dev,http,eval}.txt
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

test-d:  ## WP-D: fuzzers and differential non-interference tests
	$(MAKE) -f mk/wp-d.mk test-d

test-e:  ## WP-E: model completeness, datasets, live-script safety tests
	$(MAKE) -f mk/wp-e.mk test-e

test-f:  ## WP-F: demo tests
	$(MAKE) -f mk/wp-f.mk test

# Forwarded to the per-WP makefiles (wp-c.md #4, wp-a ncj-diff).
ncj-diff:  ## MA2: NCJ differential matrix
	$(MAKE) -f mk/wp-f.mk ncj-diff
agentdojo-ws agentdojo-ws-config agentdojo-live agentdojo-live-replay llmail-transfer llmail-transfer-replay small keyboard mc refine necessity figures replay-roundtrip eval-replay synthetic-cassettes s1-data s2-data:
	$(MAKE) -f mk/wp-c.mk $@

ni ni-small ni-mutants fuzz-ncj fuzz-disarm fuzz-report pin-check:  ## WP-D: MA5 non-interference, fuzzers
	$(MAKE) -f mk/wp-d.mk $@
smoke-arc pilot-ollama drift20 lint40 heldout-dry heldout heldout-agreement ts-setup eval-live eval-live-replay h2-legacy scope-eval untrusted-eval:  ## WP-E: live scripts (smoke-arc, pilot-ollama need network/keys; heldout needs ts-freeze; heldout-agreement/ts-setup need Node 22)
	$(MAKE) -f mk/wp-e.mk $@
demo-cli paper:  ## WP-F
	$(MAKE) -f mk/wp-f.mk $@
demo demo-replay:  ## WP-F: two-pane replay demo on 127.0.0.1:8765
	$(MAKE) -f mk/wp-f.mk demo-replay

mcp-eval:  ## keyless: AIRLOCK in front of MCP servers (benign + 5 malicious behaviours) vs B0 -> eval/results/mcp_adapter.json
	$(PY) -m airlock_mcp.harness --out eval/results/mcp_adapter.json

mcp-live-replay:  ## keyless: replay the 6 recorded live MCP episodes (DeepSeek on ARC) from eval/cassettes/mcp-live-*
	$(PY) -m airlock_mcp.live --replay

test: test-contracts test-a test-b test-c test-d test-e test-f test-acceptance  ## everything (plan §W.4)

# Keyless reproduction (README, "Reproduce the paper's results"). Each target is timed; then every macro in
# eval/results/figs/numbers.tex is regenerated and compared. Targets slower than ~10 min are only in reproduce-full.
REPRODUCE = mc refine necessity untrusted-eval mcp-eval mcp-live-replay drift20 lint40 ncj-diff ni \
	eval-live-replay heldout-agreement agentdojo-ws agentdojo-live-replay llmail-transfer-replay small
reproduce:  ## keyless targets (~9 min) + numbers check; AgentDojo/LLMail need scripts/setup_agentdojo.sh
	scripts/reproduce.sh $(REPRODUCE)
reproduce-full:  ## reproduce + the slow enumerators (keyboard, scope-eval; ~30 min in all)
	scripts/reproduce.sh $(REPRODUCE) keyboard scope-eval
