## 3 Threat model (0.3 p)

**The sealed room: hands, not eyes.** The attacker sees everything the model sees and writes every tool call, but can
act only through the gateway. We therefore remove the model and enumerate attacker action sequences (the *keyboard*).
This is stronger than a prompt-injection attacker, who only influences the model.

**Adversaries A1-A3, A5-A6** (plan §A.2): TODO copy exact definitions from the PROFILE (A1-A3, A5-A6 as named in plan §A.2: unverified here). **The door user is careless by
default**: it approves everything it is asked. A4 (an attentive user) appears only in the ablation. Model approvers
may annotate but never open doors.

**TCB:** the gateway, the tool annotations and the registry (the registry-update process, A6, is TCB and unevaluated).

**Non-claims (in brief):** answer manipulation (ρ5) is measured, not prevented; availability; covert timing channels;
no delegation chains or revocation. See §7.
