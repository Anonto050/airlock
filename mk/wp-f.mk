# Owner: WP-F (figures, demo, artifact docs, paper skeleton). Run as `make -f mk/wp-f.mk <target>`;
# `figures` lives in mk/wp-c.mk (root `make figures`).
include mk/common.mk
.PHONY: test demo-replay demo-cli paper ncj-diff

test:
	$(PYTEST) demo

demo-replay:  ## two-pane demo on http://127.0.0.1:8765 (no keys, no Docker); DEMO_PORT=... to change
	$(PY) -m demo

demo-cli:  ## same trace as text
	$(PY) -m demo --cli

paper:  ## copy the generated macros into paper/ and build paper/main.pdf (needs tectonic or latexmk)
	cp eval/results/figs/numbers.tex paper/numbers.tex
	cd paper && (tectonic -X compile main.tex || latexmk -pdf -interaction=nonstopmode main.tex)

# Fig. 2 needs all four readers. They load from AIRLOCK_THIRD_PARTY (default: third_party/ in the repo, git-ignored and
# not vendored). Without it, verify the committed eval/results/differential.json instead of drawing fewer rows.
ncj-diff:  ## differential matrix (live with AIRLOCK_THIRD_PARTY; otherwise checks the committed result)
	@tp="$${AIRLOCK_THIRD_PARTY:-third_party}"; \
	if [ -d "$$tp/nlip_sdk" ] && [ -d "$$tp/uiuc" ] && [ -d "$$tp/documents" ]; then \
	  AIRLOCK_THIRD_PARTY="$$tp" $(MAKE) -f mk/wp-a.mk ncj-diff; \
	else \
	  echo "ncj-diff: no third_party checkout at $$tp (needs nlip_sdk/, uiuc/NLIP-security-extensions/, documents/)."; \
	  echo "ncj-diff: checking the committed eval/results/differential.json instead; the live differential needs AIRLOCK_THIRD_PARTY=/path/to/third_party."; \
	  $(PY) scripts/check_differential.py; \
	fi
