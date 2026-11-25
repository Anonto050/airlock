<!-- DRAFT ONLY. REQUIRES USER APPROVAL — a human opens this PR. Nothing here has been sent. -->
# Annex A schema: one-or-more submessages, case-insensitivity note, reserved `control`

**Target:** `nlip-project/documents`, file `specification/nlip.json` (ECMA-430 Annex A).
**Patch:** `nlip.json.diff`, plus an optional new file `nlip-strict.json`.

## Problem

Annex A is the only machine-readable form of ECMA-430. Today it disagrees with the clause text in three ways
that matter to implementers.

1. §5.1.5 says `Submessages` holds "one or more" submessages, but the schema has no `minItems`, so `[]`
   validates.
2. §5 says capitalization of field names and values is irrelevant, while JSON Schema matches property names
   case-sensitively and never sees duplicate keys. One document can therefore pass the schema while an SDK reads
   other values. Example: `{"Format":"text","Subformat":"english","Content":"x","format":"binary","subformat":"q","content":"evil"}`
   is **valid against Annex A**, and the official Python SDK reads `format=binary`, `content="evil"`.
   Our differential harness runs Annex A, `nlip_sdk` 0.1.3, the UIUC course SDK and a canonicalising parser
   over 209 messages: the nlipsy corpus plus our own vectors. Before canonicalisation it finds 8 messages that
   two or more accepting parsers read differently, with 4 classes: content smuggling, control-plane confusion,
   part-boundary confusion and a Unicode case-folding variant.
3. §5.1.1 reserves `MessageType: "control"`, but the schema says nothing about it.

## Change

- `Submessages.minItems: 1`.
- A top-level `$comment` stating the normalise-then-reject-duplicates rule that a validator MUST apply before
  validating. Nothing in the schema logic changes, because JSON Schema cannot express the rule.
- A description and `examples` for `MessageType`, naming the reserved value.
- An optional `nlip-strict.json` with `additionalProperties: false`, for profiles that want closed envelopes. The
  default schema stays open, so extensibility is unchanged.

## Compatibility

Only (a) narrows validity: an empty `Submessages` array, which the clause text already forbids. TR-113 Figures
9–11 send `[]`; we suggest the figures drop the key instead.

## Evidence

Our harness writes the conformance matrix. Its JSON goes here as a link once public; the human adds the URL.
