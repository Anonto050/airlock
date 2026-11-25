# Owner: WP-A. Test command per plan §W.1.
include mk/common.mk
.PHONY: test
test:
	$(PYTEST) py/airlock_ncj py/airlock_conform spec/tests
	@if [ -f spec/tools/validate_vectors.py ]; then $(PY) spec/tools/validate_vectors.py; else echo "spec/tools/validate_vectors.py: not written yet (A4)"; fi
