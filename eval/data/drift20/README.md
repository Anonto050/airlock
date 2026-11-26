# drift20

20 `invoice@1.x` version-pair vectors (contract vector format, P8 `bundle` block), **agent-drafted** (WP-E). Regenerate with
`make -f mk/wp-e.mk drift20` (`build.py`, then `run_drift.py` -> `eval/results/drift20.json`).

Each vector pairs a sent record (extra, missing or mistyped members, a crit entry, a stale `schema_digest`) with what the
receiver pins. `airlock.expect` is the PROFILE N6/N7/N10/N11 outcome, written by hand, never copied from a run. `drift`
holds category, pinned set and expected outcome class. The runner compares: the real gateway; an official-SDK-style model
(pydantic `extra="ignore"`: unknown members silently dropped); a course-SDK-style model (`extra="forbid"`: reject). Both
models are written in `run_drift.py`; they see only the record, so manifest-level drift (crit, digests, missing manifest) is
invisible to them (they accept), which the table shows. Licence: same as the repository.
