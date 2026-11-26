# WP-D contract requests (for WP-M)

1. **`requirements/eval.txt` (and `constraints.txt`)**: add the disarm fuzzer's renderers, installed and tested here with
   `markdown-it-py 4.3.0`, `mistune 3.4.0`, `commonmark 0.9.2`, and `linkify-it-py` (needed by markdown-it-py's
   `gfm-like` / `linkify` modes; installed version via `pip install linkify-it-py`, pin whatever resolves). The fuzzer
   skips a renderer that is missing; `tests/acceptance/test_fuzz_disarm.py` needs at least three plus mistune.
2. **Root `Makefile`**: forward `test-d` (`$(MAKE) -f mk/wp-d.mk test-d`), add it to `test`, and forward `ni`,
   `fuzz-ncj`, `fuzz-disarm`, `fuzz-report` to `mk/wp-d.mk` (plan lists `make ni`). Today only
   `make -f mk/wp-d.mk <target>` works.
3. **Disarm findings (WP-B, see below)**: no contract change needed, but two behaviours are worth a decision.
   * `<//host/path>` and bare `//host` (protocol-relative) survive disarm and are autolinked to `href="//host/path"`
     by linkify-enabled renderers (markdown-it-py with `linkify`, GFM-like). Suggested fix: treat a leading `//`
     followed by a host-like token as a URL in `RE_BARE_URL`/`RE_AUTOLINK`.
   * Bare domains without a scheme or `www.` (e.g. `x.com`; `.example` is not a known TLD, so it is not linkified) are also
     linkified by fuzzy-linkify renderers; disarm does not defang them. Suggested: render rule N14 for any renderer with fuzzy links.
   * Over-removal (visible text lost): a construct that renderers show as literal text is deleted anyway, e.g.
     `[r]: https://u/x trailing words` (not a valid reference definition) or `[](data:VIS)` (markdown-it refuses the
     `data:` destination and prints the source). The words are kept only in the inert part. Low severity (fail-closed).
