# Owner: WP-C. Test command per plan §W.3 (runs against airlock._stubs until merge).
include mk/common.mk
.PHONY: test
test:
	$(PYTEST) agent eval services/llm-proxy
