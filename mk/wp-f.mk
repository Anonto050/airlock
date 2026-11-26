# Owner: WP-F (figures, demo, artifact docs, paper skeleton). Run as `make -f mk/wp-f.mk <target>`;
# root forwarding is requested in docs-dev/contract-requests/wp-f.md.
include mk/common.mk
.PHONY: test demo-replay demo-cli figures

test:
	$(PYTEST) demo

demo-replay:  ## two-pane demo on http://127.0.0.1:8765 (no keys, no Docker); DEMO_PORT=... to change
	$(PY) -m demo

demo-cli:  ## same trace as text
	$(PY) -m demo --cli

figures:  ## Figs 1-5 (PDF+SVG) + numbers.tex from eval/results/
	$(PY) -m eval.figures.make_all
