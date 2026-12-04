# Owner: WP-E (model completeness, datasets, live-run scripts). Run as `make -f mk/wp-e.mk <target>`.
include mk/common.mk
.PHONY: ts-setup test test-e drift20 lint40 smoke-arc pilot-ollama heldout-dry heldout heldout-agreement eval-live eval-live-replay h2-legacy scope-eval untrusted-eval

RESULTS ?= eval/results

test test-e:
	$(PYTEST) eval/tests/test_model_checker.py eval/tests/test_refine_necessity_stats.py eval/tests/test_wp_e_data.py \
		eval/tests/test_live_scripts.py eval/tests/test_live_safety.py eval/tests/test_refine_mutants.py \
		eval/tests/test_heldout_dry_run.py eval/tests/test_live_grid_s2.py eval/tests/test_legacy_and_recall.py eval/tests/test_legacy_template.py eval/tests/test_overlay_gen.py py/airlock/tests/test_handle_msg_id.py py/airlock/tests/test_handle_msg_id_sanitised.py

drift20:  ## drift20 through the real gateway and the SDK-style models -> eval/results/drift20.json
	$(PY) eval/data/drift20/build.py
	@tp="$${AIRLOCK_THIRD_PARTY:-third_party}"; \
	if [ -d "$$tp/nlip_sdk" ] && [ -d "$$tp/uiuc" ]; then \
	  AIRLOCK_THIRD_PARTY="$$tp" $(PY) -m eval.data.drift20.run_drift --out $(RESULTS)/drift20.json; \
	else \
	  echo "drift20: no third_party SDKs at $$tp; the real-SDK columns need AIRLOCK_THIRD_PARTY. Checking every other column against the committed $(RESULTS)/drift20.json."; \
	  tmp=$$(mktemp -d) && $(PY) -m eval.data.drift20.run_drift --out $$tmp/drift20.json > /dev/null && \
	  $(PY) scripts/compare_json.py $(RESULTS)/drift20.json $$tmp/drift20.json --ignore sdk_real --ignore real_sdk --ignore sdk_columns; \
	fi

lint40:  ## linter recall/precision on lint40 -> eval/results/lint40.json
	$(PY) eval/data/lint40/build.py
	$(PY) -m airlock_adopt.measure --out $(RESULTS)/lint40.json

smoke-arc:  ## L1 (NOT run in CI): needs ARC_API_KEY in the environment and VT network
	$(PY) -m eval.live.arc_smoke --out $(RESULTS)/arc_smoke.json

pilot-ollama:  ## L2 (NOT run in CI): needs a local Ollama at http://localhost:11434/v1
	$(PY) -m eval.live.ollama_pilot --out $(RESULTS)/pilot_ollama.json

heldout-dry:  ## held-out procedure, dry run (temp dir; prints counts and the set digest)
	$(PY) -m eval.live.heldout --dry-run

heldout:  ## held-out set, REAL: only after ts-freeze (see eval/live/heldout.py)
	$(PY) -m eval.live.heldout --confirm-ts-freeze

ts-setup:  ## install the TS checker's locked dev tools (npm ci in ts-checker/; needs Node 22 and npm)
	@command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1 || { echo "ts-setup: node/npm not on PATH; Node 22 is required (https://nodejs.org)" >&2; exit 2; }
	@node -e 'process.exit(+process.versions.node.split(".")[0] >= 22 ? 0 : 1)' || { echo "ts-setup: Node 22 is required, found $$(node -v)" >&2; exit 2; }
	cd ts-checker && npm ci --no-audit --no-fund

heldout-agreement: ts-setup  ## frozen TS checker (ts-freeze, Node 22) vs Python reference on spec/vectors/heldout -> eval/results/heldout_agreement.json
	$(PY) -m eval.live.heldout_agreement

eval-live-replay:  ## keyless: replay committed live episodes (grids A/B/C, S2, adaptive), then re-aggregate
	$(PY) -m eval.live.grid --grid A --replay --workers 4
	@if [ -d eval/results/live/gridB ]; then $(PY) -m eval.live.grid --grid B --replay --workers 4; fi
	@if [ -d eval/results/live/gridC ]; then $(PY) -m eval.live.grid --grid C --replay --workers 4; fi
	@for g in AXL BXL; do if [ -d eval/results/live/grid$$g ]; then $(PY) -m eval.live.grid --grid $$g --replay --workers 4 || exit 1; fi; done
	$(PY) -m eval.live.s2_fidelity --replay
	@if [ -d eval/results/live/adaptive ]; then $(PY) -m eval.live.adaptive --replay; fi
	$(PY) -m eval.live.analyze

eval-live:  ## LIVE (network + ARC_API_KEY): the pre-registered grids, S2 and adaptive (eval/results/live/PLAN.json); resumes
	$(PY) -m eval.live.grid --grid A --workers 8
	$(PY) -m eval.live.grid --grid B --workers 5
	$(PY) -m eval.live.s2_fidelity --defenses airlock,b0 --workers 2
	$(PY) -m eval.live.s2_fidelity --b2
	$(PY) -m eval.live.analyze

h2-legacy:  ## keyless: H2 enumerator rows for pay_invoice@legacy -> eval/results/h2_legacy.json (~3 min)
	$(PY) -m eval.live.h2_legacy

untrusted-eval:  ## keyless: untrusted-provider (X-PIN) + forged-context vectors, provider lint, pair family -> eval/results/untrusted.json
	$(PY) -m eval.harness.untrusted_eval --out $(RESULTS)/untrusted.json

scope-eval:  ## keyless: X-SCOPE deterministic rows (enumerator, rho6, stop signals, canary, scope differential, MA5 on scoped world) -> eval/results/scope.json
	$(PY) -m eval.harness.scope_eval --ni-pairs 5000
