# Owner: WP-A. Test command per plan §W.1.
include mk/common.mk
.PHONY: test ncj-diff spec-build conform-check
test:
	$(PYTEST) py/airlock_ncj py/airlock_conform spec/tests
	$(PY) spec/tools/validate_vectors.py

# Regenerate derived spec files (domain schemas, templates, public vectors, nlipsy mapping).
spec-build:
	$(PY) spec/tools/build_spec.py
	$(PY) spec/tools/build_untrusted.py
	$(PY) spec/tools/build_nlipsy_mapping.py
	$(PY) spec/tools/build_skill.py

# A6: differential matrix before/after NCJ.
DIFF_OUT ?= eval/results/differential.json
ncj-diff:
	$(PY) -m airlock_conform diff --out $(DIFF_OUT)

conform-check:
	$(PY) -m airlock_conform check
