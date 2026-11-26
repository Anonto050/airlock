# WP-F contract requests

## 2026-11-26 #1 root Makefile forwarding (additive)
Forward the WP-F targets, as was done for WP-C: `demo-replay demo-cli` and `test-f`, plus `test-f` in `test:`.

```make
test-f:  ## WP-F: figures, demo
	$(MAKE) -f mk/wp-f.mk test
demo demo-replay demo-cli:
	$(MAKE) -f mk/wp-f.mk $(if $(filter demo,$@),demo-replay,$@)
```
`make figures` already reaches `eval/figures/make_all.py` through `mk/wp-c.mk`; that file now draws Figs 1-5.
Also add `.PHONY` entries. Until applied, use `make -f mk/wp-f.mk <target>`.

## 2026-11-26 #2 requirements
`requirements/eval.txt` and `constraints.txt` already pin `matplotlib==3.11.2` (merge M1); nothing to add. `numpy`
(a matplotlib dependency, pinned) is imported by `make_fig2.py`.

## 2026-11-26 #3 results file
`eval/results/differential.json` (output of `make ncj-diff`, deterministic) is committed by WP-F because Fig. 2
reads it. WP-M may prefer to make `eval-replay` depend on `ncj-diff` instead.

## 2026-11-26 #4 LaTeX
`acmart.cls` and `pdflatex` are not on this machine; `paper/` is Markdown (`paper/main.md` + `paper/sections/`).
A later step should port it to `acmart` `sigconf` and add the `make paper` page check.

## 2026-11-26 #5 third_party
The differential harness (WP-A, `airlock_conform/adapters.py`) defaults to an absolute path outside the repo and the repo has no `.gitmodules`. Please vendor or pin a `third_party/` checkout (or document the fetch), and make `make ncj-diff` fail with a message when a reader is missing. WP-F added the check in `mk/wp-f.mk ncj-diff` and a guard in Fig. 2.
