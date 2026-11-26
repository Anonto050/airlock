# Hackathon compliance checklist (plan §F)

Status: DONE (in repo, verified here) · PARTIAL · GAP (needs a human or a missing tool) · NOT RUN.

| Requirement / criterion | Where | Command / file | Status |
|---|---|---|---|
| ACM double column, 5 pp + 2 pp | `paper/` | `paper/main.md`, `paper/sections/` | PARTIAL: Markdown skeleton with real numbers and TODOs; `acmart` and `pdflatex` absent, no page check |
| Single-blind names and affiliations | `paper/main.md` | placeholders `TODO-AUTHOR-*` | GAP: authors must supply |
| Open source, MIT/Apache | `LICENSE`, `NOTICE` | Apache-2.0 | DONE; making the repo public needs user approval |
| Setup, usage, repro steps | `README.md`, `ARTIFACT.md` | claims table C1-C20 | DONE (venv path); Docker path not run |
| Evaluation artifacts | `eval/results/`, `eval/cassettes/`, `spec/vectors/` | committed | PARTIAL: cassettes are synthetic; real runs pending |
| Runnable end-to-end demo + scaled-down config | `demo/`, `make small` | `make -f mk/wp-f.mk demo-replay`, `--cli` | DONE without Docker; root `make demo-replay` pending contract request #1 |
| 3-5 min video by the authors | `paper/video-script.md` | script only | GAP: authors must record; fidelity beat needs real runs |
| HotCRP submission | n/a | n/a | GAP: human submits |
| ECMA-434 SCO mapping | `paper/upstream/U2`, `U3`, appendix A2 | | PARTIAL: drafts exist, appendix table TODO |
| Independently implemented agents interoperate | `py/airlock_conform`, Fig. 2 | `make ncj-diff` | PARTIAL: 4 readers in-process; live servers, TS checker, nlipsy NOT RUN |
| Area 04 core (validation, versioning, usability) | `spec/PROFILE.md`, teaching deny codes | `make test-a`, demo | DONE |
| Area 03 tie-in (SE, gateway) | `py/airlock/se.py`, `services/edge-course` | `make test-b` | DONE (Docker service NOT RUN) |
| Area 06 tie-in (purpose, counterparties, logs) | gateway, hash-chained logs | `make test-acceptance` | PARTIAL: no delegation chains or revocation (stated non-goal) |
| Figures 1-5 | `eval/figures/` | `make figures` | DONE; Fig. 4 synthetic placeholder |
| Evaluation 25 % (§E) | `eval/results/` | C6-C9 | PARTIAL: H2, necessity, model check, refinement, MA5 NI and fuzzers done (merge M2); LLM RQ3 not |
| Reproducibility 15 % | keyless commands | `ARTIFACT.md` | DONE for venv path; `make artifact-check` not implemented |
| Ecosystem 20 % | `paper/upstream/` | drafts | GAP: PRs and reports must be opened by a team member |
