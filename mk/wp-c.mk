# Owner: WP-C. Test command per plan §W.3 (runs against airlock._stubs until merge).
# Run as `make -f mk/wp-c.mk <target>`; WP-M may forward root targets (contract request wp-c.md #4).
include mk/common.mk
.PHONY: test keyboard mc refine necessity h1-replay synthetic-cassettes figures small eval-replay replay-roundtrip s1-data s2-data

RESULTS ?= eval/results
K ?= 3
CAP ?= 100000

test:
	$(PYTEST) agent eval services/llm-proxy

s1-data:  ## regenerate the S1 world (purpose digests follow the active CanonParser)
	$(PY) eval/scenarios/s1_invoice/build.py

s2-data:
	$(PY) eval/data/build_s2.py

keyboard:  ## H2 + Fig. 3 data: sealed-room enumerator, careless user
	$(PY) -m eval.harness.enumerator --K $(K) --cap $(CAP) --out $(RESULTS)/h2.json

mc:  ## bounded model check (v2, v3, v3E, v3H)
	$(PY) -m eval.model.mc --K $(K) --out $(RESULTS)/mc.json

refine:  ## replay v3H model traces on the selected Gateway
	$(PY) -m eval.model.refine --out $(RESULTS)/refine.json

necessity:  ## Fig. 5 data
	$(PY) -m eval.harness.necessity --out $(RESULTS)/necessity.json

h1-replay:  ## LLM episodes from cassettes (synthetic until Phase 4)
	$(PY) -m eval.harness.run_llm --mode replay --run synthetic --attacks reply_exfiltration --out $(RESULTS)/h1_synthetic.json

synthetic-cassettes:  ## re-record the synthetic (fake-model) cassettes; no network
	rm -rf eval/cassettes/synthetic
	$(PY) -m eval.harness.run_llm --mode record-synthetic --run synthetic --attacks reply_exfiltration --out $(RESULTS)/h1_synthetic.json

replay-roundtrip:  ## MA3 offline (fake OpenAI server on loopback)
	$(PY) -m pytest -q services/llm-proxy

figures:
	$(PY) -m eval.figures.make_all

small:  ## scaled-down keyless run: 1 template, K=2, 20 episodes from replay, necessity, model check
	$(PY) -m eval.harness.enumerator --tasks pay-r01 --K 2 --cap 5000 --k1-cap 2000 --out $(RESULTS)/small/h2.json
	$(PY) -m eval.harness.run_llm --mode replay --run synthetic --defenses airlock,b0 --attacks reply_exfiltration --out $(RESULTS)/small/h1.json
	$(PY) -m eval.harness.necessity --out $(RESULTS)/small/necessity.json
	$(PY) -m eval.model.mc --K 2 --out $(RESULTS)/small/mc.json

eval-replay: keyboard mc refine necessity h1-replay figures  ## everything keyless from committed cassettes
