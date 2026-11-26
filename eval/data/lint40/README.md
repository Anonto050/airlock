# lint40

40 tool annotations (`tools.json`), 20 clean controls and 20 with one seeded mis-annotation each (`labels.json`), **agent-drafted**
(WP-E), not harvested from real servers. Regenerate `make -f mk/wp-e.mk lint40` (`build.py`, then `python -m airlock_adopt.measure`).

Measured at tool level. First vocabulary: recall 0.65, precision 0.867. After widening the vocabulary and matching egress
names by token (`airlock_adopt`): recall 1.0, precision 0.952 (the one false positive is `convert_currency`'s `to_ccy`).
**Caveat:** the vocabulary was extended after seeing the misses on this same set, so the 1.0 is a tuned number; a held-out
lint set is needed for an honest estimate.
