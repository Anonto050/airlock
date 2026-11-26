# WP-E contract requests

1. **Root Makefile forwarding (WP-M).** Add to `.PHONY` and forward to `mk/wp-e.mk`:
   `test-e smoke-arc pilot-ollama drift20 lint40 heldout-dry heldout` (`$(MAKE) -f mk/wp-e.mk $@`), and add `test-e` to `test`.
2. **`tests/acceptance/test_ma4_ma6_model_necessity.py` line 65-66 (WP-M).** The merge decision (d) assertion
   `ref["results"]["pay"]["skipped_tlit"] > 0` is obsolete: T-LIT traces are now concretised as logged DOOR-1 literal mints
   (click literals; merge decision c). Replace it with `skipped_tlit == 0`, `tlit_traces > 0`,
   `literal_uses == literal_uses_logged`, and add the `pay_multi*` runs to the agreement loop (all 1.0). `make test-acceptance`
   fails on exactly this assertion until then (90 pass, 1 fail). Also `merge-decisions.md` (d): both limitations are closed.
3. **`HandleView.msg_id`: done** (additive, optional, last field; `CHANGELOG-spec.md` "WP-E"; `gateway-api.md` could now
   say that `ref` plus `msg_id` identify a handle, WP-M text only).
4. `requirements/`: none needed. `eval/live` uses only stdlib plus the in-tree proxy.
