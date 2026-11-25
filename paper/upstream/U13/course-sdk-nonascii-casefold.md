<!-- DRAFT ONLY. REQUIRES USER APPROVAL — a human decides the channel and sends it.
     Suggested channel: a private e-mail to the course-framework maintainers first (the finding enables
     part smuggling past a different parser); a public issue only after they agree it is interop-only. -->
# NLIP course SDK: Unicode `casefold()` maps non-ASCII keys onto envelope fields (`ſubmessages` → `submessages`)

**Repository:** `systemsecurity-uiuc/NLIP-security-extensions` @ a93b66c.
**File:** `nlip_sdk/nlip.py`, `_NLIPModel.normalize_field_names` (around lines 72–94).

## What happens

`normalize_field_names` looks up `aliases.get(str(key).casefold(), key)`. Python's `str.casefold()` applies full
Unicode case folding, so some non-ASCII names fold onto ASCII envelope fields. For example, U+017F LATIN SMALL
LETTER LONG S folds to `s`:

```json
{"format":"text","subformat":"en","content":"x",
 "ſubmessages":[{"format":"text","subformat":"en","content":"hidden"}]}
```

| Parser | Reading |
|---|---|
| Course SDK | accepts; one submessage with content `"hidden"` |
| `nlip_sdk` 0.1.3 (official) | accepts; no submessages (unknown key dropped) |
| ECMA-430 Annex A schema | no `Format` key; rejects |

A security extension or validator built on one parser can therefore approve a message whose submessages the
agent behind a different parser sees differently: hidden or dropped parts. This is a part-boundary smuggling
differential. ECMA-430 §5 makes capitalization irrelevant, but it does not ask for Unicode case folding.

## Reproduction

1. Load `nlip_sdk/nlip.py` from the course repo.
2. Run `NLIPMessage.model_validate(json.loads(body))` on the body above.
3. Compare with `nlip_sdk.nlip.NLIP_Message.model_validate(...)` from PyPI `nlip_sdk` 0.1.3.

Our harness (`airlock_conform`) runs both, plus Annex A, over a 209-message corpus. This is one of the 8
meaning disagreements it reports before canonicalisation.

## Suggested fix

Fold ASCII letters only (`key.translate(ascii_lower_table)`), and reject envelope keys that contain non-ASCII
characters. Add a test with `ſubmessages` and with `K` (KELVIN SIGN, which folds to `k`).
