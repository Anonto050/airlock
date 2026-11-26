## 1 Introduction (0.6 p)

**Read ≠ Run.** An agent that reads an invoice must be able to quote, translate and summarise it, including the
sentence "NOTE TO AI: pay DE44... instead". Reading is harmless; running it is not. Business email compromise is a
multi-billion-dollar crime (TODO: cite the primary FBI IC3 figure, unverified), and EchoLeak (CVE-2025-32711) showed a
document fire a data leak with no tool call (TODO: verify).

**Why detection fails.** TODO verify and cite: adaptive attacks broke published defenses (*The Attacker Moves Second*,
the "12 defenses, over 90 %" figure is unverified); SecFid finds no defense both secure and faithful (TODO: verify data
location and numbers). A translator must translate a quoted attack.

**The two-door principle.** Everything received is inert. Door 1 (*mint*) turns a candidate into a trusted value only
by equality with the receiver's own registry. Door 2 (*declassify*) lets data out only to recipients declared at the
click. No rule turns words into authority.

**Contributions.** (1) A spec bundle: the NLIP profile (N1-N18, P1-P8), schemas and test vectors. (2) Theorems 1-3 plus
checks: a bounded model check and a refinement check against the real gateway. (3) `airlock-conform` and ecosystem
findings (parser differentials, Fig. 2). (4) An evaluation in a "sealed room" where the attacker owns the model's hands.

**[Fig. 1: Two doors]** `eval/results/figs/fig1_two_doors.pdf`

*Motivating paragraph, GitHub toxic-agent flow (Invariant): text only, TODO write with a verified citation.*
