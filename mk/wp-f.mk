# Owner: WP-F (figures, demo, artifact docs, paper skeleton). Run as `make -f mk/wp-f.mk <target>`;
# root forwarding is requested in docs-dev/contract-requests/wp-f.md. `figures` lives in mk/wp-c.mk (root `make figures`).
include mk/common.mk
.PHONY: test demo-replay demo-cli paper-md ncj-diff

test:
	$(PYTEST) demo

demo-replay:  ## two-pane demo on http://127.0.0.1:8765 (no keys, no Docker); DEMO_PORT=... to change
	$(PY) -m demo

demo-cli:  ## same trace as text
	$(PY) -m demo --cli

paper-md:  ## fill {{macros}} in paper/ from eval/results/figs/numbers.tex into paper/rendered/ (run `make figures` first)
	$(PY) paper/fill.py

# Fig. 2 needs all four readers. They load from AIRLOCK_THIRD_PARTY (default: a path outside this repo, which a
# clean checkout does not have). Fail loudly instead of silently drawing fewer rows.
ncj-diff:  ## differential matrix with a clear error when the third_party checkout is missing
	@tp="$${AIRLOCK_THIRD_PARTY:-/Users/riad/Documents/SafeOSE/third_party}"; \
	if [ ! -d "$$tp/nlip_sdk" ] || [ ! -d "$$tp/uiuc" ] || [ ! -d "$$tp/documents" ]; then \
	  echo "ncj-diff: third_party checkout not found at $$tp (needs nlip_sdk/, uiuc/NLIP-security-extensions/, documents/)." >&2; \
	  echo "Set AIRLOCK_THIRD_PARTY=/path/to/third_party. The repo does not vendor it; eval/results/differential.json is committed." >&2; \
	  exit 2; fi
	AIRLOCK_THIRD_PARTY="$${AIRLOCK_THIRD_PARTY:-/Users/riad/Documents/SafeOSE/third_party}" $(MAKE) -f mk/wp-a.mk ncj-diff
