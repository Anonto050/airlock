# Upstream drafts (plan §D) — DRAFTS ONLY

**Nothing in this directory has been opened, filed or sent.** Every item REQUIRES USER APPROVAL:
1. A human reviews the draft.
2. The human picks the channel; private items stay private.
3. The human opens or sends it.
4. The human records the link in `LINKS.md`.

Agents never run `gh pr create`, never run `gh issue create`, and never send mail.

| ID | Target | Draft | State |
|---|---|---|---|
| U1 | `nlip-project/documents` Annex A | `U1/PR.md`, `U1/nlip.json.diff`, `U1/nlip.json`, `U1/nlip-strict.json` | draft |
| U2 | ECMA-434 SCO-N1 Canonical Message Interpretation | `U2/SCO-N1.md` | draft |
| U3 | ECMA-434 SCO-N2 Content Authority Isolation | `U3/SCO-N2.md` | draft |
| U4, U5a, U6, U7, U11, U13 | short issue/PR texts | `ISSUES.md` | draft |
| U13 (first instance) | course SDK Unicode case folding (`ſubmessages`) | `U13/course-sdk-nonascii-casefold.md` | draft, private channel suggested |
| U5b–e, U8–U10, U12, U14 | — | not drafted in this round | — |

`U1/nlip.json.diff` is a unified diff against `third_party/documents/specification/nlip.json` @ 933af92. Both
schema files pass `Draft202012Validator.check_schema`.
