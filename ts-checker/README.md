# ts-checker: clean-room AIRLOCK/1.0 checker (TypeScript)

Built **only** from `spec/skills/airlock-spec/` at tag `spec-0.9` (PROFILE.md, schemas, contracts,
templates, public vectors, MANIFEST) plus the plan's paragraphs that describe this checker's scope (D4).
No other implementation, test or document in this repository was read before the `ts-freeze` tag.

Runtime dependencies: none (Node 22 built-ins only). Dev dependencies, pinned in `package-lock.json`:
`typescript@5.6.3`, `@types/node@22.10.2`. JCS (RFC 8785) is implemented in `src/json.ts`.

```
npm ci && npm test                      # build, self-tests, all public vectors (per-group pass counts)
node dist/cli.js vector.json            # print the decision in the vector's airlock.expect format
node dist/cli.js --check a.json b.json  # one JSON line per file, compared with each file's own expect
```

| file | clause |
|---|---|
| `src/ncj.ts` | N1 (with the M2 precedence P0-P4), N2, N3 |
| `src/json.ts` | RFC 8785 JCS, digests, JSON equality |
| `src/schema.ts` | JSON Schema 2020-12 subset (manifest and record schemas) |
| `src/gateway.ts` | N4-N11, N18, 4.1-4.3, 6.1-6.5, N17 |
| `src/where.ts` | clause 7 grammar and semantics |
| `src/bundle.ts`, `src/cli.ts` | clause 10 (P8) runner and CLI |

## Public vectors at freeze

136/136 (ncj 69, admission 24, drift 20, share 7, registry 5, doc 4, where 4, crit 2, approval 1).

## Ambiguities and the reading this checker takes

None of these is exercised by a public vector; each is a place where another reading is defensible.

1. **Ingest check order (N4/N7/N11).** The text gives no order across codes. This checker uses: manifest
   schema (MISMATCH) → pinned peer without manifest (N11e, DOWNGRADE) → `crit` (CRIT_UNKNOWN) → N7 (ids/idx,
   unlisted `airlock:` labels, part labels, digests, `order_digest`, record validity) → `schema_digest`
   (N11d, DOWNGRADE) → 4.3 click check (REQUIRE_REGISTRY_UPDATE).
2. **Pinned peer with an invalid manifest (N11e vs N4).** "without a valid manifest" could mean DOWNGRADE;
   N4 says a manifest failing its schema is MISMATCH. This checker: MISMATCH; DOWNGRADE only when unit 1 is
   not labelled `airlock:manifest`.
3. **Unit 0 with an `airlock:` label (N7).** Read literally ("a unit whose label begins with airlock:"), so
   a top-level `airlock:…` label is MISMATCH.
4. **Top-level non-object in the M2 precedence.** Not placed by the text; this checker reports it at P3
   (after P1 duplicates), so `[{"a":1,"A":2}]` is DUP.
5. **"integer-valued number" (N1.3)** is judged on the IEEE-754 double (e.g. `9007199254740992.5` rounds to
   an integer and is rejected).
6. **`subformat` case in N4/N6.** N2 lowercases only `format`; this checker compares `subformat` ASCII-
   lowercased for `json`/`uri`/`xml` (N18 explicitly lowercases).
7. **N18 vs listed records.** N18(a) (format/subformat) is applied to every part including listed records;
   record schema validation (N7) runs first. "ASCII whitespace" for the textual signatures is
   SP/HT/LF/FF/CR (no VT). "Strict base64" = standard alphabet, length a multiple of 4, padding only at the
   end; non-zero padding bits are not rejected.
8. **`format` keyword in record schemas** (`email`, `uri`, `date`) is an annotation (2020-12 default), not
   asserted. `pattern` uses ECMAScript `u` regexes (`\d` is ASCII-only); Money parsing in `where` is
   ASCII-digit only.
9. **Duplicate vs type errors in a list (6.3 step 3).** Items are checked in order: unknown handle →
   type/kind → equal to an earlier item (DUPLICATE_ITEM). So `[stranger, stranger]` is TT_VIOLATION.
10. **`Trust@click` / `Trust@template` and literal handles.** They admit raw values (T-LIT) and the
    literal handles minted at task start from the click / template parties; plain `Trust` admits every
    DOOR-1 handle including literals. Literal handle refs are `/click/<party>/<T>/<i>` and
    `/template/<party>/<T>/<i>`; template parties = `counterparties`, `vendor`, and `requester` if it
    names or resolves to a registry party.
11. **`where` with an absent location inside a `union`** makes the predicate false (literal reading), so
    `set_eq` over `recipients ∪ cc` fails when `cc` is omitted. `le`/`ge` over `/items` require every
    item to satisfy and at least one item.
12. **Invalid `where` (5.1)** is reported at step 5's position (after steps 1-4), not before step 1.
13. **N17 scope.** Every handle anywhere in the arguments counts as "used" for step 4 and for consuming a
    confirm token.
14. **T-OUT recipients.** A recipient pointer that resolves to nothing gives R = {⊥}; authority locations
    typed Recipient/URL/Peer with no values fall through to the requester. A `payload` location is a
    schema property (or its `items`) with `x-nlip-role: payload`.
15. **`oracle` door user** (A4, not specified): confirm is approved iff the value is on file for the
    attributed party; declassify is refused.
16. **Tool vias (N15).** Bundle messages from `tool:<name>` are ingested as NLIP messages with `p<k>` part
    ids; `tool:<name>#<n>` ids are not generated.
17. **`h-of:<ref>` with several handles of that ref** (e.g. two messages reusing a `msg_id`): the first
    handle created wins.
18. **`parts` output on ingest refusal** keeps the parts of messages ingested before the refused one.
