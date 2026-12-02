## 5 Implementation (0.3 p)

One Python stack: `py/airlock_ncj` (canonical parser, JCS, digests), `py/airlock` (gateway, registry, disarm, teaching
deny codes, hash-chained effect and decision logs, HTTP mirror), `py/airlock_conform` (differential harness and CLI),
`services/tools` (mock tools), `services/llm-proxy` (record/replay proxy, a mediation by-product). The gateway is the
reference monitor: complete (every sink call goes through it), tamper-evident (logs verify), small. TODO: LOC from `cloc`
(not run), adoption LOC for the course framework (stretch).

Independent implementations: a clean-room TypeScript checker, written only from the frozen spec bundle (no runtime
dependencies, its own JCS implementation) and frozen before the held-out set existed, passes all public vectors and agrees with
the Python reference on all held-out vectors (§6). It surfaced 18 spec ambiguities, now listed for a PROFILE revision.
The Rust nlipsy peer server was not built (Rust unavailable).

**Methodology note (Amendment L):** models are open-weight, served on-prem (VT ARC) and locally (Ollama); exact IDs and
dates in the appendix (A5). TODO: real model IDs and record dates. No paid API, no vendor lock-in; the stack is open and
re-runnable.
