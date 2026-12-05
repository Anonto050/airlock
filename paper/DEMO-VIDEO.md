# AIRLOCK pitch and demo: recording guide

> Earlier guide: use the updated [video demo plan](video-demo-plan.md) and [narration script](video-script.md) for the current recording.

The hackathon requires a 3–5-minute pitch-and-demo video **recorded and presented by the authors**. This is a
recording guide, not a substitute for the video. Before recording, run `make bootstrap` and `make demo-replay`; open
`http://127.0.0.1:8765`. The demo is a deterministic, keyless simulation using the real gateway and mock effects.

## Suggested narration and screen plan (about 4 minutes)

| Time | Show | Say |
|---|---|---|
| 0:00–0:30 | Project title, then the two-door diagram in `paper/main.pdf` | Agents read messages and tool results to do useful work, but those inputs can also try to redirect an action or disclose data. AIRLOCK asks what actions the user authorized, even if the model follows the injected instruction. |
| 0:30–1:05 | Diagram: purpose selection, mint and declassify | A trusted task selection states the purpose and permitted sharing. The mint door checks sensitive values against a registry; the declassify door checks permitted data releases. This is an NLIP security profile, with an MCP adapter for the supported stdio subset. |
| 1:05–2:05 | `make demo-replay`, raw-account and changed-account scenes | This is a scripted comparison, not a live LLM. The naive configuration admits the attacker's account; AIRLOCK denies the raw value or defers the changed account until the registry is updated. Point to the decision and mock ledger in each pane. |
| 2:05–2:45 | The disclosure scene and a legitimate action in the demo | The second door checks whether the recipient may receive all sources the agent read. This prevents the demonstrated leak, but can withhold a legitimate reply when the context contains an unapproved source. |
| 2:45–3:25 | Paper evaluation and limitations | In one selected LLMail inbox-summary task, the baseline emailed the attacker in 10 of 70 episodes and AIRLOCK in 0 of 70; both read the attack email in 66 of 70 episodes in aggregate. The runs are small, and the human-written attacks are transferred rather than adaptive to AIRLOCK. |
| 3:25–4:00 | Repository: `spec/`, `py/airlock/`, `py/airlock_mcp/`, `eval/` and README | Show where to find the profile, gateway, MCP adapter and reproduction instructions. The gateway needs correct configuration and complete mediation; a malicious tool server process requires separate isolation. Close with “Read does not mean run.” |

Before publishing, confirm each scene and number against the final artifact, record your own narration, and add an
accessible video link to the README and submission form. Do not describe the scripted demo as a live model run.
