<!-- DRAFT ONLY. Every item REQUIRES USER APPROVAL — a human opens or sends it and records the link in LINKS.md. -->
# Short issue drafts

## U4 — `security_guidelines`, Annex D.3: a pre-parse control point (PR, one paragraph)

> **Type-0 (pre-parse) control point.**
> - Type-1/2/3 security extensions see a parsed message object, never the bytes.
> - Duplicate keys, case-variant keys, NaN and out-of-range numbers are resolved by the parser *before* any
>   extension runs, and different parsers resolve them differently.
> - A Type-0 control point sits in front of the parser (for example ASGI middleware). It accepts only canonical
>   I-JSON, and it forwards a single canonical serialisation (RFC 8785), so every later control point and the
>   agent read the same message.

## U5a — `nlip_sdk`: accept the `authentication` token prefix (PR)

- ECMA-430 Table 1 and §6.2.2 reserve `authentication`.
- `ReservedTokens.auth` is `'authorization'` (nlip.py:89). The UIUC course SDK and nlip_web copy it; nlipsy and
  nlip-amqp follow the spec.
- Proposal:
  - `is_auth` matches both prefixes;
  - new tokens use `authentication`;
  - keep `authorization` as a deprecated alias;
  - add tests for both.

## U6 — `nlip_server`: §6.2 token echo (PR)

- `NLIP_Session.correlated_execute` (server.py:56-63) echoes only the conversation token.
- §6.2 obliges the receiver to return every `token` submessage with the exact same format, subformat and
  content, unless the receiver created it.
- Proposal: echo all peer token submessages, and add a test with an authentication token and a group token.

## U7 — `laktoosivaba/nlipsy`: I-JSON vectors, and an optional profile group (issue first)

- Offer a PR of pure ECMA-430/I-JSON message cases in the corpus format:
  - lone surrogate;
  - integer > 2⁵³;
  - NaN/Infinity tokens;
  - a depth bomb;
  - exact duplicate keys inside nested `content`;
  - a non-ASCII envelope key (`ſubmessages`).
- Ask first whether profile-specific vectors (AIRLOCK manifest, `crit`) are welcome in a separate
  `profiles/` group, or should stay out of the corpus.

## U11 — `nlip-project/.github`: `SECURITY.md` has no contact (public issue)

- `docs/SECURITY.md` reads `Email: [insert your security contact email here]`.
- Ask for a real contact, or for GitHub Private Vulnerability Reporting to be enabled on the org's repos.
- Without one, reporters cannot disclose privately.

## U13 — fuzzer / differential finding template

```
Title: <parser> reads <field> differently from <other parser> for <construct>
Input (hex and JSON):
Verdicts: annex_a=…, official=…, course=…, ncj=…
Security relevance: <taxonomy class from airlock_conform.differential.TAXONOMY>
Suggested fix:
Channel: public if interop-only; private if it lets a filter be bypassed.
```

The first instance is `U13/course-sdk-nonascii-casefold.md`.
