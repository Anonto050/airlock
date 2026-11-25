<!-- DRAFT ONLY. REQUIRES USER APPROVAL — a human opens/sends. Target: nlip-project/documents or security_guidelines. -->
# 7.2.x Runtime & Behaviour: Canonical Message Interpretation (SCO-N1)

*Proposed for ECMA-434, Profile 2, in the clause style of 7.2.1–7.2.7.*

## 7.2.x.1 Objective

Every conforming end-point and intermediary that accepts an NLIP message shall assign it exactly one meaning.
Security extensions, validators and agents that handle the same message shall then act on the same field values.

## 7.2.x.2 Threats addressed

1. **Parser and validator differentials.** Examples:
   - exact duplicate member names, resolved differently by different JSON parsers;
   - member names that differ only by capitalization, which ECMA-430 §5 makes one field while the Annex A schema
     treats them as two;
   - member names that differ only under Unicode case folding (for example U+017F in `ſubmessages`);
   - number literals outside the IEEE-754 safe-integer range.
2. **Control-message downgrade or upgrade.** A `MessageType` spelling is honoured by one implementation and
   dropped by another.
3. **Loss of authentication tokens.** Implementations recognise different reserved token prefixes
   (`authentication` versus `authorization`).
4. **Resource exhaustion.** Deep nesting, very many submessages, oversized bodies, or remote schema references
   that a validator dereferences.

## 7.2.x.3 Countermeasures

A conforming end-point or intermediary:

a) shall accept only I-JSON (IETF RFC 7493) input in UTF-8: no `NaN` or `Infinity`, no lone surrogates, and
   integers within ±(2⁵³−1);

b) shall match envelope member names (message and submessage fields) using ASCII case-insensitive comparison
   only. It shall reject a message in which two member names of one object are equal, or equal after ASCII
   case folding. It shall reject an envelope member name that contains a non-ASCII character;

c) should, when acting as an intermediary, forward only the canonical re-serialisation of an accepted message:
   IETF RFC 8785 (JCS), with envelope member names in lowercase. Every downstream parser then sees one spelling;

d) shall bound nesting depth, the number of submessages and the message size. It shall not dereference remote
   schema references (`$ref`) found in message content;

e) shall recognise the reserved token prefixes exactly as ECMA-430 Table 1 defines them.

## 7.2.x.4 Verification

A language-neutral corpus of recorded messages with expected verdicts. The nlipsy conformance case format is
one; the AIRLOCK `ncj` vectors extend it. The verification also uses a black-box tester that sends each case to
an end-point and compares acceptance (`airlock-conform URL [--via-edge]`). After canonicalisation, no two
accepting implementations should read different field values for any accepted case.

## 7.2.x.5 Relation to other SCOs

SCO-N1 is a prerequisite for 7.3.1 (prompt-injection prevention) and 7.3.2 (runtime behaviour controls). A
filter that parses a message differently from the agent behind it can be bypassed regardless of how good the
filter is.
