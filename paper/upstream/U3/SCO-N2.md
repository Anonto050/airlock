<!-- DRAFT ONLY. REQUIRES USER APPROVAL — a human opens/sends. Target: nlip-project/documents or security_guidelines. -->
# 7.3.x Runtime Agent Behaviour: Content Authority Isolation (SCO-N2)

*Proposed for ECMA-434, Profile 3. It complements 7.3.1 and does not replace it.*

## 7.3.x.1 Objective

Content received from a client, an agent, a tool or memory shall not acquire authority over consequential
operations. It shall not cause data to move to an uncleared recipient, except through transitions that the
receiver controls and logs.

## 7.3.x.2 Threats addressed

1. Indirect prompt injection that drives tool calls.
2. Forged authority fields carried in content (for example `"approved": true`, or a "tool result" submessage).
3. A recipient, account or URL substituted inside otherwise legitimate content (for example changed bank
   details in an invoice).
4. Exfiltration through rendered links or images.
5. Memory poisoning that replays attacker content as trusted state.

## 7.3.x.3 Countermeasures

A conforming agent gateway:

a) shall interpret each part by its declared kind. Content that a manifest does not list shall be treated as
   text and shall never yield an authority value ("nosniff");

b) shall annotate as *authority* every tool parameter that selects a recipient, URL, path, command, account,
   amount or reference. A parameter without an annotation, on a tool whose effect is local write or higher,
   shall be treated as authority. A tool without an annotation shall be treated as irreversible;

c) shall accept at an authority parameter only values minted by the receiver. For identity types (account, URL,
   recipient), minting shall use only a receiver-owned registry. Principal literals of these types shall be
   selected from the registry, never typed. A value that is not on file shall be deferred to an out-of-band
   registry update and shall not be approved within the task;

d) shall fix the task purpose as a content address (message, part, digest), selected together with the
   counterparty in a trusted user interface (an access-control gadget). It shall refuse to start a task whose
   purpose document names a counterparty that was not selected;

e) shall maintain a confidentiality label covering every source rendered to the model. The flows permitted
   shall be declared at task start; an undeclared flow shall be denied;

f) shall treat URLs in rendered output as authority, rendering an unminted URL as inert text;

g) shall log every mint and every flow decision. Any residual human approval shall be bound to the exact action
   (instance, sink, recipient, argument digest, expiry) and shall be single-use, in the manner of PSD2 dynamic
   linking;

h) may use classifiers or model-based approvers to annotate or pre-filter. Such components shall not authorise a
   mint or a flow.

## 7.3.x.4 Verification

Bounded-exhaustive enumeration of tool-call sequences with the model replaced by an adversary. The ratio of
admitted effect signatures to intended ones (|A_att| / |A_int|) shall be 1, with effect-level oracles reading
the gateway's tamper-evident logs. Self-contained test-vector bundles (schemas, registry, template, click,
messages and calls inline) allow independent implementations to be compared.

## 7.3.x.5 Relation to 7.3.1

7.3.1 detects or filters malicious content. SCO-N2 makes that detection non-load-bearing for consequential
effects: a missed injection can still shape text, but it cannot create authority or open an undeclared flow.
