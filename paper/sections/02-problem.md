## 2 Problem, measured (0.35 p)

**P1. One message, many meanings.** We fed one corpus of {{DiffCases}} byte strings (nlipsy vectors, public bundle
messages and public NCJ vectors) to four readers: the ECMA-430 Annex A schema, the official Python SDK, the course SDK
and the AIRLOCK canonical parser (`differential.json`). All {{DiffPairsDisagreeBefore}} of {{DiffPairsTotal}} reader
pairs disagree somewhere. On {{DiffMeaningBefore}} messages, readers that all accept the bytes read different envelopes
(field smuggling, control-plane confusion, hidden submessages): the official SDK disagrees with the case-sensitive
Annex A validator on {{DiffOfficialAnnex}} and with the course SDK on {{DiffOfficialCourse}}; Annex A and the course SDK
never disagree on meaning ({{DiffAnnexCourse}}). This is the agent analogue of HTTP request smuggling. After the
canonical parse (NCJ, N1-N3), {{DiffMeaningAfter}} such cases remain; the edge accepts {{DiffEdgeAccepted}} and rejects
{{DiffEdgeRejected}} ({{DiffEdgeDup}} duplicate-key, {{DiffEdgeInvalid}} invalid). **[Fig. 2]**

*Caveat to state:* the Annex A reader accepts {{DiffAnnexAfterAccepted}} canonical messages (it expects PascalCase
members), so "after" is agreement on meaning among readers that accept, not universal acceptance, and Fig. 2's last row
is vacuous for Annex A. Live-server rows (nlipsy, AIRLOCK edge over HTTP): TODO, needs Rust/Docker (not run on this
machine).

**P2. Parts cannot say what they may cause.** `"approved": true` is a claim and nothing marks it as one. A valid field
can carry an attack; types say nothing about authority. TODO verify the quotation: ECMA-434 §7.3.1 asks to detect or
filter malicious content; we argue for typing sinks instead.

**Stakes and timing.** BEC losses: TODO (verified figure). TODO verify: NLIP is expected to reach ISO around January
2027, the last cheap moment to standardise "content carries no authority" and one canonical reading.
