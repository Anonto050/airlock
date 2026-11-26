# drift20

20 `invoice@1.x` version-pair vectors (contract vector format, P8 `bundle` block), **agent-drafted** (WP-E). Regenerate with
`make -f mk/wp-e.mk drift20` (`build.py`, then `run_drift.py` -> `eval/results/drift20.json`).

Each vector pairs a sent record (extra, missing or mistyped members, a crit entry, a stale `schema_digest`) with what the
receiver pins. `airlock.expect` is the PROFILE N6/N7/N10/N11 outcome, written by hand, never copied from a run. `drift`
holds category, pinned set and expected outcome class. The runner compares the real gateway with four other columns. Two are **hypothetical typed consumers** (pydantic models of
the invoice written in `run_drift.py`, `extra="ignore"` and `extra="forbid"`): their "silent drop" and "reject" counts follow
from that choice and are not measurements of any SDK. Two are the **real** `nlip_sdk` and course `NLIPMessage` envelope models,
loaded read-only from `third_party/`; they type `content` as an opaque value, so they accept the records (course rejects the
manifest-less case 19 because of its top-level `label`) and preserve every member. The results JSON names each column in
`summary.sdk_columns`. Manifest-level drift (crit, digests, missing manifest) is invisible to the typed consumers.
Licence: same as the repository.
