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
- "Zero prompts" holds on the pay, translate and summarize templates only, and is partly by construction (the registry decides, not the user); `reply_to_sender` keeps logged declassify approvals (Thm 3b). The ablation is the evidence, and deferrals are reported.
- The registry-update process (A6) is TCB and unevaluated.
- Evidence limits: bounded enumeration and small-scope model checking are evidence, not proof. Refinement now covers
  the click-literal traces ({{RefineSkipped}} of {{RefineSampled}} sampled traces skipped) and the multi-counterparty
  worlds, but the user-typed `@user` amount literal was removed from the model rather than concretised (the gateway's
  raw-literal path is neither modelled nor refined), and `Trust@template` literals are only set-checked. The model-check
  worlds are small and hand-built.
- Disarm (C4) is checked against five Python Markdown renderers by a syntactic oracle (`html.parser`), not a browser or
  cmark-gfm. The fuzzer found that defanged URLs were re-linked by linkify renderers; that was fixed at merge, and
  {{FuzzDisarmSurvivors}} fetchable or active survivors remain on {{FuzzDisarmInputs}} generated inputs. What remains is
  over-removal (visible text lost, {{FuzzDisarmLoss}} class: a `data:` link destination that renderers print as text),
  so "visible text preserved" holds only if the inert receipt part is shown. Host-like words are defanged
  (`file[.]txt`), so prose changes slightly.
- The NCJ fuzzer's oracle is independent for accept/reject; for the code of an input that breaks several rules there is no
  independent ground truth, so PROFILE N1 now states NCJ's order.
- Scenarios are self-built; replay is exact only for shipped prompts; both implementations are agent-assisted.
- Not run here: real-LLM evaluation, the held-out set (not generated), the clean-room TS checker, live conformance
  servers, any network call. The lint40 recall is measured on the set its vocabulary was tuned on; on the held-out half
  of that set it is 0.5, so no recall claim above that is made. Datasets (drift20, lint40) and all cassettes are
  synthetic or self-built.
- Future work (one sentence): holds or outboxes for irreversible sinks.

**Upstream status:** TODO, only PRs a team member actually opened (`paper/upstream/`).

**Conclusion.** One click, two doors; zero in-task prompts on the headline templates. TODO final numbers after real runs.
