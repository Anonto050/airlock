---
name: airlock-spec
description: Build an independent AIRLOCK/1.0 checker (NCJ parser + gateway admission) from PROFILE.md, the JSON Schemas and the public vector bundles only. Use when implementing or testing a clean-room AIRLOCK implementation in any language.
---

# airlock-spec — clean-room build brief

You are building an independent implementation of the AIRLOCK/1.0 NLIP profile. **Implement from the files in
this directory only**: `PROFILE.md` (normative text), `schemas/` and `contracts/` (normative JSON Schemas),
`templates/` (the S1 templates, annotations and registry) and `vectors/` (normative examples). Do not read any
other implementation, repository or web page; if the text is ambiguous, write the ambiguity down instead of
guessing from elsewhere.

## What to build

1. **NCJ** (PROFILE clause 2, N1–N3): bytes → reject `AIRLOCK_CANON_DUP` / `AIRLOCK_CANON_INVALID`, or the
   canonical JCS bytes with lowercase envelope keys, plus N3 digests.
2. **Gateway checker** (clauses 3–9): ingest NLIP messages into parts and handles, then decide `mint` and
   `call` steps, producing a decision (`admitted`, `code`) per step and the list of executed effects.
3. **A vector runner** (clause 10). It MUST be **data-driven over each vector's `bundle`**: schemas, registry,
   template, click, annotations, messages and calls all come from the bundle. Never special-case a template,
   sink, schema or vector name.

## Rules that are easy to get wrong

- Implement `where` **exactly** as the closed grammar of PROFILE clause 7 (`le`, `ge`, `in`, `set_eq`,
  `subset`, optionally wrapped in `all`). Any other operator or shape makes the template invalid (fail closed).
- Part ids are positional: `p0` is the top-level content, `p<k>` is `submessages[k-1]`; the manifest is unit 1
  and yields no part.
- T-CALL checks run in the order of PROFILE 6.3; the first failure is the decision.
- List arguments are **sets** (P1): duplicates are `DUPLICATE_ITEM`; `uses` counts calls, not items (P7).
- `{"$handle": "h-of:<ref>"}` names the handle whose ref is `<ref>`; an unresolvable ref is passed through as
  the handle id itself, which names nothing (`UNKNOWN_HANDLE`).
- The default door user is **careless** (approves every screen); `door_user: "refuse"` refuses every screen.

## Done when

Every file under `vectors/` passes: for vectors with `airlock.expect.ncj`, your NCJ verdict matches; for
bundles, `expect.ingest`, `expect.parts`, every `expect.decisions` entry and the exact `expect.effects` list
match. Report the pass count per group (`ncj`, `admission`, `where`, `registry`, `share`, `crit`, `doc`,
`approval`, `drift`) and list every failure with the PROFILE clause you believe it exercises.

`MANIFEST.sha256` lists the SHA-256 of every file in this bundle as frozen at `spec-0.9`.
