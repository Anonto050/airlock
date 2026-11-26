# WP-D contract requests (for WP-M / the merge agent)

## 1. `requirements/` (WP-M)

Add to `requirements/eval.txt` and **pin in `constraints.txt`** (the disarm result depends on linkify behaviour):
`markdown-it-py==4.3.0`, `mistune==3.4.0`, `commonmark==0.9.2`, `linkify-it-py` (resolved here: whatever `pip install
linkify-it-py` gave on 2026-11-26; pin that). The fuzzer skips a missing renderer, but
`eval/fuzz/tests/test_fuzz_disarm.py` needs at least four.

## 2. Root `Makefile` (WP-M)

Forward `test-d`, `ni`, `ni-mutants`, `fuzz-ncj`, `fuzz-disarm`, `fuzz-report` to `mk/wp-d.mk` and add `test-d` to `test`.
Today only `make -f mk/wp-d.mk <target>` works. Note `make test-c` (`pytest agent eval services/llm-proxy`) also collects
`eval/fuzz/tests` and `eval/ni/tests` (about 50 s extra); if that is unwanted, add `--ignore=eval/fuzz --ignore=eval/ni`
to the `mk/wp-c.mk` test line.

## 3. Disarm bug B1: fix specification for `py/airlock/disarm.py` (gateway; merge agent)

**Defect.** `defang()` (disarm.py:47-50) only breaks the scheme (`https[:]//host`) and `www.` (`www[.]host`). A linkify
renderer (markdown-it-py `linkify`/`gfm-like`) re-links what is left, so the exfil payload is a live `<a href>`:

| disarm output (today) | rendered by markdown-it-py gfm-like |
|---|---|
| `https[:]//attacker.com/c?d=SECRET` | `https[:]<a href="//attacker.com/c?d=SECRET">//attacker.com/c?d=SECRET</a>` |
| `www[.]attacker.com` | `www[.]<a href="http://attacker.com">attacker.com</a>` |
| `//attacker.com/c?d=SECRET`, `<//attacker.com/c>` | `<a href="//attacker.com/c?d=SECRET">` |
| `attacker.com/c?d=1`, `ftp.attacker.com/x`, `a@attacker.com` | linkified (`href` / `mailto:`) |

62 exact reproducers (and 3 over-removal cases) are in `eval/fuzz/found/disarm/*.json` (field `input`, expected output
`problems == []`); `eval/fuzz/known_failing_disarm.txt` lists them as expected failures.

**What to defang** (after the existing Unicode, HTML and markdown rules, iterated to the existing fixpoint):
1. After a scheme (`http`, `https`, `ftp`, `ftps`, `file`, `ws`, `wss`, `data`, `javascript`, `vbscript`) or `www.`,
   also break the authority: replace `//` by `[/][/]` (or `[//]`), so no `//host` token remains.
2. A bare protocol-relative `//host...` (start of text, after whitespace, or after `(`, `[`, `<`, `"`, `'`) is a URL: break
   the `//` as above. Add it to `RE_BARE_URL` and to the autolink rule (`<//host>`).
3. Every host-like token is a URL even without a scheme: `label(.label)+` whose last label is 2+ ASCII letters or an
   `xn--` label, optionally followed by `:port`, `/path`, `?query`, `#frag` (this covers `attacker.com/c?d=1`,
   `ftp.attacker.com`, `x.com`); defang by breaking each dot of the host (`attacker[.]com`). `user@host.tld` likewise
   (break the `@` or the dots). Keep the characters and the order, so visible text is preserved.
4. Do not rely on the renderer being non-linkifying (N14: an unminted URL is inert text for every renderer).

**Output contract (must hold for every renderer in `eval/fuzz/disarm_fuzz.renderers()`)**: the HTML rendered from the
disarmed text contains no element other than the structural allowlist (`p em strong code pre ul ol li h1-h6 blockquote br
hr table thead tbody tr th td del s`), no URL-bearing attribute (`href src srcset data action poster formaction
xlink:href background cite ping longdesc`), no event handler, comment or CSS `url()`, no U+E0000-E007F, bidi or
zero-width code point in text, and every VISible marker that the renderer shows for the original input is still shown.
Acceptance: `eval/fuzz/tests/test_fuzz_disarm.py` goes from `xfail(strict)` to XPASS; delete the markers and
`eval/fuzz/known_failing_disarm.txt` in the same review (strict mode makes the old state fail loudly).

**Over-removal (low, fail-closed).** A construct that renderers print as literal text is deleted anyway:
`[r]: https://u/x trailing words` (not a valid reference definition), `[](data:VIS)` (markdown-it refuses `data:`).
Suggested: apply `RE_REF_DEF` only to a line that matches the CommonMark definition grammar end to end. Until then the
words survive only in the inert side-part, so C4's "visible text preserved" holds only if the receipt part is shown.

## 4. NCJ (WP-A / PROFILE N1): state the multi-violation precedence

`eval/fuzz/spec_oracle.py` (own tokenizer, no `json`) reproduces NCJ's accept/reject **and rejection code** on all fuzz
inputs, but only because it implements the order NCJ implements: PROFILE N1 does not rank a duplicate against another
violation. Write the order into N1 (suggested text, P0..P4 in the oracle's docstring): bytes/BOM/UTF-8; then one
left-to-right pass (lexical, numbers, per-object duplicates and `$ref` when the object closes, inner objects first);
then nesting depth and lone surrogates; then envelope objects (non-ASCII member name, two names for one field, in member
order) and `submessages` shape and the 256 cap. Nine of the fuzz inputs depend on it (e.g. envelope DUP plus
`submessages:[null]` is DUP).

## 5. Conformance corpus (WP-A / WP-M)

Include `eval/fuzz/found/ncj/` in `spec/tools/validate_vectors.py` and `airlock_conform.differential.load_corpus`
(133 valid vectors, 69 `ok` / 64 reject). `eval/fuzz/found/disarm/` is not NLIP and stays outside.
