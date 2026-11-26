# AIRLOCK: Read ≠ Run for Agent-to-Agent Messages

> **Template note.** The ACM `acmart` class (`sigconf`) is not downloaded on this machine and `pdflatex` is not
> installed, so the paper is kept as Markdown: this file plus `sections/`. Porting to LaTeX is mechanical (one
> `\input` per section file; macros from `eval/results/figs/numbers.tex`). Target: ACM double column, 5 pages main plus
> 2 pages references and appendix, single-blind.

**Authors (single-blind; placeholders).** TODO-AUTHOR-1 (TODO-AFFILIATION-1, TODO-EMAIL-1);
TODO-AUTHOR-2 (TODO-AFFILIATION-2, TODO-EMAIL-2). *The team must supply names and affiliations.*

**Page budget (plan §G.1):** Abstract 0.15 · 1 Intro 0.6 · 2 Problem 0.35 · 3 Threat model 0.3 · 4 Design 1.35 ·
5 Implementation 0.3 · 6 Evaluation 1.6 · 7 Related/limits/conclusion 0.35 = 5.0 pp. Appendix and references 2 pp.

## Sections

0. [Abstract](sections/00-abstract.md)
1. [Introduction](sections/01-introduction.md)
2. [Problem, measured](sections/02-problem.md)
3. [Threat model](sections/03-threat-model.md)
4. [Design](sections/04-design.md)
5. [Implementation](sections/05-implementation.md)
6. [Evaluation](sections/06-evaluation.md)
7. [Related work, limitations, conclusion](sections/07-related-limits.md)
8. [Appendix A1-A6 and references](sections/08-appendix.md)

## Figures (built by `make figures` from `eval/results/`, in `eval/results/figs/`)

| Fig | File | Data |
|---|---|---|
| 1 Two doors | `fig1_two_doors.{pdf,svg}` | vector drawing |
| 2 One message, many meanings | `fig2_conformance.{pdf,svg}` | `differential.json` |
| 3 The attacker's hands add nothing | `fig3_keyboard.{pdf,svg}` | `h2.json` |
| 4 Security vs utility frontier | `fig4_frontier.{pdf,svg}` | `h1_synthetic.json` (**synthetic placeholder cassettes**) |
| 5 Every door earns its place | `fig5_necessity.{pdf,svg}` | `necessity.json`, `mc.json`, `refine.json` |

Every number below is either taken from `eval/results/` (marked with its file) or carries a `TODO` marker because it
depends on real (non-synthetic) model runs, the live conformance servers, the clean-room TypeScript checker, or
upstream actions that have not happened.
