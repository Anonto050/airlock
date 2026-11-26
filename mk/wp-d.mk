# Owner: WP-D. Fuzzers and differential non-interference. Run as `make -f mk/wp-d.mk <target>`
# (root forwarding needs a WP-M contract request: docs-dev/contract-requests/wp-d.md).
include mk/common.mk
.PHONY: test-d test ni ni-small fuzz-ncj fuzz-disarm fuzz-report

NI_PAIRS ?= 5000
FUZZ_N ?= 3000
OUT ?= eval/fuzz/results

test-d test:  ## WP-D fast tests (NI 400 pairs, fuzzers 500 inputs), offline
	$(PYTEST) tests/acceptance/test_ma5_ni.py tests/acceptance/test_fuzz_ncj.py tests/acceptance/test_fuzz_disarm.py

ni:  ## MA5: 5,000 differential NI pairs on the real gateway
	$(PY) -m eval.ni.ni_diff --pairs $(NI_PAIRS) --seed 1 --out eval/ni/results/ni.json

ni-small:  ## 500 pairs
	$(PY) -m eval.ni.ni_diff --pairs 500 --seed 1

fuzz-ncj:  ## NCJ differential fuzzer; appends new signatures one way into eval/fuzz/found/
	@mkdir -p $(OUT)
	$(PY) -m eval.fuzz.ncj_fuzz --n $(FUZZ_N) --seed 1 --append --out $(OUT)/ncj.json

fuzz-disarm:  ## disarm vs real renderers (exit 1 = findings, reported not fatal here)
	@mkdir -p $(OUT)
	-$(PY) -m eval.fuzz.disarm_fuzz --n $(FUZZ_N) --seed 1 --out $(OUT)/disarm.json

fuzz-report: fuzz-ncj fuzz-disarm
