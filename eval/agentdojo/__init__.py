"""AgentDojo `workspace` domain (S4, stretch item 1.1): deterministic core, no LLM.

Configuration only (annotations, schemas, registry, templates, click fixtures) over the frozen gateway; see
docs-dev/agentdojo.md. AgentDojo (MIT, ethz-spylab/agentdojo) is *not* vendored: `replay.py` imports it from a
separate venv (see the Makefile target `agentdojo-ws`). Everything else here runs keyless in the repo venv.
"""
