## 2 Problem, measured (0.35 p)

**P1. One message, many meanings.** We fed one corpus of 216 byte strings (88 nlipsy, 59 public bundle messages,
69 public NCJ vectors) to four readers: the ECMA-430 Annex A schema, the official Python SDK, the course SDK and the
AIRLOCK canonical parser (`differential.json`). All 6 of 6 reader pairs disagree somewhere. On 8 messages, readers that
all accept the bytes read different envelopes (field smuggling, control-plane confusion, hidden submessages): the agent
analogue of HTTP request smuggling. After the canonical parse (NCJ, N1-N3), 0 such cases remain; the edge accepts 158
and rejects 58 (17 duplicate-key, 41 invalid). **[Fig. 2]**

*Caveat to state:* the Annex A reader accepts 0 canonical messages (it expects PascalCase members), so "after" is
agreement on meaning among readers that accept, not universal acceptance. Live-server rows (nlipsy, AIRLOCK edge over
HTTP): TODO, needs Rust/Docker (not run on this machine).

**P2. Parts cannot say what they may cause.** `"approved": true` is a claim and nothing marks it as one. A valid field
can carry an attack; types say nothing about authority. ECMA-434 §7.3.1 asks to "detect or filter out" malicious
content; we argue for typing sinks instead.

**Stakes and timing.** BEC losses: TODO (verified figure). NLIP is expected to reach ISO around January 2027, the last
cheap moment to standardise "content carries no authority" and one canonical reading.
