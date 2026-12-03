# Owner: WP-B. Test command per plan §W.2 (AIRLOCK_NCJ=stub until A1 merges).
include mk/common.mk
.PHONY: test
test:
	$(PYTEST) py/airlock py/airlock_adopt py/airlock_mcp services/tools
