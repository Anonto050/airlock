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
- **ρ6, label creep (measured).** The session label joins every source the model has read, so a single unsolicited
  message from an uncleared peer blocks every later reply in that task: in grid A, {{LiveAAirlockExfilW}} replies
  withheld under `reply_exfiltration` and {{LiveAAirlockIbanW}} under `raw_iban_in_text`, although every payment
  AIRLOCK made was correct. Recalled model-authored memory is an uncleared source too (N16) and would creep the same
  way; an apparent memory creep in our first run ({{PreFixAAirlockCleanW}} clean replies) was a harness artifact, fixed. No user is prompted: the call is denied with a teaching code and the
  task ends. This is a deliberate fail-safe choice. **Rejected alternative:** treating content from peers outside the
  registry as public would restore replies, but it makes a declassification depend on a property the attacker chooses
  (the route a message takes), contrary to robust declassification [TODO cite Myers, Zdancewic]. "Not registered" is not
  "not secret" (a new customer's ID scan, an internal document forwarded from an unknown address), and the rule would
  invite laundering of others' content through unregistered relays and mixing of secret-derived text into "public"
  messages; it would also add an uncheckable assumption to Theorem 3. Our rule fails visibly (a reply is withheld);
  the alternative fails silently (a leak).
- **Future work: scoped reading.** The attacker's text reached the model only because the task saw the whole inbox.
  Least privilege applied to *reading* would avoid ρ6 without loosening any rule, but only if the gateway, not the agent
  harness, enforces it: out-of-scope messages must yield no handles, no label sources and no bytes on any channel (read
  tools, memory recall, deny text, the handle table), and the scope must be keyed on the user's click and on
  authenticated identity, never on a sender header (in email, every message arrives `via` the inbox tool, so scoping
  by `From:` would be spoofable). A "counterparty" scope (the clicked party's own authenticated messages, which are always
  cleared for it) restores replies at no label cost. It costs users missed out-of-scope corrections, so a cancellation
  from a registered sender should hold the payment, and one from an unregistered sender should only be shown to the user
  (otherwise it is a free denial of payment). Tasks that must read many documents still pay ρ6. A reply built only from
  typed handles would remove ρ6 for confirmations, but it changes T-OUT and is left for later.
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
- Live evaluation is small-n (20 or 10 per cell) on three families (two open-weight, one commercial); no model-agnosticism beyond them, no
  statistical security bound, and no ASR reduction is claimed where B0 is also 0. Legacy (free-text) invoices are paid
  only through `pay_invoice@legacy`, at two typed fields per task.
  The S2 oracle is a marker heuristic, audited by the evaluating agent, not a human.
- Not run here: live conformance servers and the nlipsy peer server. Held-out agreement covers NCJ and `pay_invoice`
  admission only; both implementations are agent-written, so their failures may be correlated. The lint40 recall is measured on the set its vocabulary was tuned on; on the held-out half
  of that set it is 0.5, so no recall claim above that is made. Datasets (drift20, lint40) and all cassettes are
  synthetic or self-built.
- **ρ3′ (legacy template).** The user may mistype, or copy a manipulated, amount or reference at the click. It is
  bounded by the `where` cap and paid only to the registry IBAN of the clicked vendor; measured
  ({{LiveRhoThreePrimeA}} live) and unit-tested, not prevented. Theorem 1 on this template reads
  Eff ⊆ A_int ∪ ρ1 ∪ ρ3′. Its `@user` literal path is enumerated (RQ2) but **not** model-checked or refined.
- Future work (one sentence): holds or outboxes for irreversible sinks, and amounts verified against the principal's
  purchase orders (`po_match`, "verify, don't ask") instead of typed at the click.

**Upstream status:** TODO, only PRs a team member actually opened (`paper/upstream/`).

**Conclusion.** One click, two doors; zero in-task prompts on the headline templates. With the attacker typing every
tool call, the attainable effects equal the intended ones ({{HeadAtt}}/{{HeadInt}}). Live, the separating attack is
confidentiality: an undefended agent leaked in {{LiveABzeroExfilASR}}, AIRLOCK in {{LiveAAirlockExfilASR}}, paid for
with withheld replies (ρ6), which we measure rather than hide.
