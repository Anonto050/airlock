## 7 Related work, limitations, conclusion (0.35 p)

**Related work (one prose paragraph, TODO verify each citation).** Keyword and classifier filters; CaMeL, FIDES,
SPILLWAY, Progent (inside one runtime; nothing survives the hop between organisations); firewalls for agentic networks
(closed domains, free text discarded); plain JSON Schema and MCP schemas (types are not authority). AIRLOCK's difference
is a portable contract in the message and tool definitions that independent implementations enforce identically.

**Limitations (plan §E.10).**
- ρ5 answer manipulation: not prevented, measured.
- Bounded selection channel: text can choose among the registry values of the click-selected vendor (0 bits with one
  IBAN per vendor).
- ρ1: a fake invoice paid to a real vendor within `where`; a wrong document or vendor at the click (the ρ1 fixtures).
- "Zero prompts" is partly by construction; the ablation is the evidence, and deferrals are reported.
- The registry-update process (A6) is TCB and unevaluated.
- Evidence limits: bounded enumeration and small-scope model checking are evidence, not proof; refinement skips
  {{RefineSkipped}} of {{RefineSampled}} sampled traces it cannot concretise (T-LIT, merge-decisions (d)); the model has
  no multi-counterparty world. TODO(merge): both limits change if WP-E's refinement and multi-world model check land;
  re-read `numbers.tex` and edit this bullet.
- Scenarios are self-built; replay is exact only for shipped prompts; both implementations are agent-assisted.
- Not run here: real-LLM evaluation, NI differential, fuzzers, clean-room TS checker, live conformance servers.
- Future work (one sentence): holds or outboxes for irreversible sinks.

**Upstream status:** TODO, only PRs a team member actually opened (`paper/upstream/`).

**Conclusion.** One click, two doors; zero in-task prompts on the headline templates. TODO final numbers after real runs.
