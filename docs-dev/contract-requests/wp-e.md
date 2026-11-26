# WP-E contract requests

1. **Root Makefile forwarding (WP-M).** Add to `.PHONY` and forward to `mk/wp-e.mk`:
   `test-e smoke-arc pilot-ollama drift20 lint40 heldout-dry heldout` (`$(MAKE) -f mk/wp-e.mk $@`), and add `test-e` to `test`.
2. **`tests/acceptance/test_ma4_ma6_model_necessity.py` lines 65-66 (WP-M).** The assertion
   `ref["results"]["pay"]["skipped_tlit"] > 0` is obsolete. Replace it with `skipped_tlit == 0`, `tlit_traces > 0`,
   `literal_uses == literal_uses_logged`, `literal_set_mismatches == 0` and `literal_log_set_mismatches == 0`, and add the
   `pay_multi*` runs to the agreement loop (all 1.0). `make test-acceptance` fails on exactly this assertion until then
   (90 pass, 1 fail).
   **Wording for `merge-decisions.md` (d) (accurate, replaces "both limitations are closed"):** the click-literal path
   (`Trust@click`, minted at `start_task` with a logged DOOR-1 `literal` row) is now modelled and refined, with an exact
   literal-set check that catches over-minting. The user-typed `@user` amount literal of the earlier model was **removed from
   the model, not concretised**: the gateway's raw-literal path (`_raw_literal`, origin "user") is neither modelled nor
   refined. `Trust@template` literals are checked as part of the literal set but no model action uses them. The "no
   multi-counterparty model world" limitation is closed (worlds `multi*`, P3).
3. **`HandleView.msg_id`: added** (additive, optional, last field; `CHANGELOG-spec.md` "WP-E").
4. **`HandleView.msg_id` must be sanitised (gateway, stub: WP-M/WP-B).** `py/airlock/gateway.py:433` exposes `a.msg_id` raw,
   but msg_id is sender-chosen (up to 128 characters, `classify.py:38`) and `HandleView` is what the LLM adapter renders.
   Fix, one line, in the gateway and the stub (`_stubs.py:241`): pass `cap(strip_unicode(a.msg_id), 64) if a else None`
   as the last `HandleView` argument. Add to `gateway-api.md`: "`HandleView.msg_id` is untrusted sender text, stripped of
   invisible characters and capped at 64 characters". WP-E ships
   `py/airlock/tests/test_handle_msg_id_sanitised.py::test_msg_id_is_stripped_and_capped` as `xfail(strict=True)`: when the
   fix lands the test XPASSes and fails the suite; then delete the marker.
5. `requirements/`: none. `eval/live` uses only the stdlib and the in-tree proxy.
6. **Cross-WP edit to record:** WP-E edited `py/airlock_adopt/` (WP-B's directory): the linter vocabulary and a `baseline` flag
   (default behaviour changed), plus `py/airlock_adopt/measure.py`. Approve it or move the vocabulary behind a flag.
