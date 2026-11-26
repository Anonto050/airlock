## 4 Design (1.35 p)

**4.1 Wire format and part kinds.** A message is an NLIP envelope plus an `airlock:manifest` submessage listing each
part's id, kind, schema and digest, and an order digest. Parts the manifest does not list are `Text`. TODO: condensed
example message (take from `eval/scenarios/s1_invoice/messages.json`, record r01).

**4.2 Sink annotations and effects.** Each tool carries `x-nlip-effect`, per-parameter `x-nlip-role` (authority or
payload) and `x-nlip-type`; a parameter that takes authority is a *socket* that names the shapes it accepts.

**4.3 Templates and the purpose click.** The only in-task human input: document (fixes the purpose digest),
registry vendor (fixes the counterparty), `share` declaration. *One click, two doors; zero in-task prompts on the headline templates.*

**4.4 The typing box and theorems.** Four shapes (Text ○, Prop ◇, Cand △, Trust □), eight rules (T-TEXT, T-REC, T-EXT,
T-LIT, T-MINT, T-CALL, T-OUT, T-RECALL). Thm 1: an admitted authority argument is traceable to a logged mint.
Thm 2: Text bytes never change a decision (teaching messages are built from typed data only). Thm 3: data leaves only
through logged declassification. Assumptions: TODO list from §A.4. Refinement replays the click-literal path (T-LIT at the click, logged DOOR-1 `literal` mints) and checks the literal set
exactly; {{RefineSkipped}} of {{RefineSampled}} sampled traces are skipped in `refine.json`. The user-typed amount literal
of the earlier model was removed from the model, not concretised: the gateway's raw-literal path is neither modelled nor
refined (see §7).

**4.5 Refurbished classics.** Smuggling normalisation (N1-N3), nosniff-style rendering (N14), Trusted Types
(sockets), same-origin (same-record rule), Verification of Payee (registry match), BLP declassification (Door 2).

**4.6 Why the human is not the door.** TODO: ≤ 120 words from plan §G.1, citing only verified sources (Anthropic
auto-mode posts, Roesner et al. S&P'12, CaMeL Table 8, EU Instant Payments Regulation VoP).

*Amendment X sentence:* domains supply schemas, annotations, a registry and templates.
