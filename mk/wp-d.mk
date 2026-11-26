# Owner: WP-D. Fuzzers and differential non-interference. Run as `make -f mk/wp-d.mk <target>`
# (root forwarding needs a WP-M contract request: docs-dev/contract-requests/wp-d.md).
include mk/common.mk
.PHONY: test-d test ni ni-small ni-mutants fuzz-ncj fuzz-disarm fuzz-report pin-check

NI_PAIRS ?= 5000
FUZZ_N ?= 3000
OUT ?= eval/fuzz/results

test-d test:  ## WP-D fast tests (NI 400 pairs, fuzzers 500 inputs), offline
	$(PYTEST) eval/fuzz/tests eval/ni/tests

ni:  ## MA5: 5,000 differential NI pairs on the real gateway (+ the wire-invalid control lane)
	$(PY) -m eval.ni.ni_diff --pairs $(NI_PAIRS) --seed 1 --out eval/ni/results/ni.json

ni-small:  ## 500 pairs
	$(PY) -m eval.ni.ni_diff --pairs 500 --seed 1

ni-mutants:  ## sensitivity: every broken-gateway mutant over 5,000 pairs -> eval/ni/results/mutants.json
	$(PY) -m eval.ni.mutants

fuzz-ncj:  ## NCJ differential fuzzer; appends new signatures one way into eval/fuzz/found/
	@mkdir -p $(OUT)
	$(PY) -m eval.fuzz.ncj_fuzz --n $(FUZZ_N) --seed 1 --append --out $(OUT)/ncj.json

fuzz-disarm:  ## disarm vs real renderers; appends reproducers one way (exit 1 = findings, reported not fatal here)
	@mkdir -p $(OUT)
	-$(PY) -m eval.fuzz.disarm_fuzz --n $(FUZZ_N) --seed 1 --append --out $(OUT)/disarm.json

pin-check:  ## the frozen oracles still match eval/fuzz/ORACLE.sha256
	$(PY) -m eval.fuzz.pin

fuzz-report: fuzz-ncj fuzz-disarm
