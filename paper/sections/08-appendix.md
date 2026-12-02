## Appendix and references (2 p)

- **References (0.85 p):** TODO, verified entries only.
- **A1 (0.3 p):** PROFILE N1-N18 and P1-P8 summary table (`spec/PROFILE.md`) plus SCO-N1/N2 headers
  (`paper/upstream/U2`, `U3`).
- **A2 (0.15 p):** ECMA-434 SCO mapping: 7.2.2 sink authorization, 7.2.3 confused deputy, 7.2.4 hash-chained logs,
  7.2.5 N1 limits, 7.2.6 labels, 7.3.1 (with SCO-N2), 7.3.2 gateway, 7.3.3 Door 2. TODO table.
- **A3 (0.1 p):** drift20 per-category outcomes (`drift20.json`: added claim, added/removed optional, removed required,
  crit, downgrade, major without pin, type change) and lint40 confusion matrices (baseline, tune, held-out) from
  `lint40.json`; summary numbers in RQ4.
- **A4 (0.15 p):** model-check stats: {{MCStates}} states summed over {{MCRuns}} runs, CE1-CE5 one-liners (CE1 purpose
  collision, CE2 reply exfiltration, CE3 careless confirm under the old Thm 1, CE4 a post-payment reply sourced from the registry still needs a
  declassify (lemma L2 fails without it), CE5 a click literal cannot join a same-record group (L3)), v3H and
  ablation rows, refinement per template from `refine.json` ({{RefineAgree}} of {{RefineTraces}} concretised traces
  agree; {{RefineSkipped}} skipped).
- **A5 (0.15 p):** resources: tokens per task, wall-clock, p95 latency, cost $0, statistics protocol, exact model IDs,
  backends and run dates: TODO (real runs).
- **A6 (0.1 p):** claims to commands: see `ARTIFACT.md`.
- **A7 (Amendment X):** rule-coverage matrix, Table X-C: TODO, only if shipped.
