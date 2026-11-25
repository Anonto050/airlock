"""C12 static checks on compose.yaml (Docker is absent, so this is not `docker compose config`; D1 runs that):
the agent sits on net_agent only, the replay proxy has no outbound network, and every network except
net_llm_out is internal."""
import os
import re

from eval.harness.world import ROOT

TEXT = open(os.path.join(ROOT, "compose.yaml"), encoding="utf-8").read()


def block(name: str) -> str:
    m = re.search(rf"^  {re.escape(name)}:[^\n]*\n((?:    .*\n|\n)*)", TEXT, re.M)
    assert m, name
    return m.group(1)


def test_agent_only_on_net_agent():
    assert re.search(r"networks: \[net_agent\]", block("agent"))
    assert "net_ui" not in block("agent") and "net_tools" not in block("agent")


def test_replay_proxy_is_keyless_and_offline():
    b = block("llm-proxy")
    assert "BACKEND: replay" in b and "net_llm_out" not in b and "ARC_API_KEY" not in b


def test_only_llm_out_is_external():
    nets = re.search(r"^networks:\n((?:  .*\n)*)", TEXT, re.M).group(1)
    for line in nets.strip().splitlines():
        name = line.split(":")[0].strip()
        assert ("internal: true" in line) == (name != "net_llm_out"), line
    assert "net_llm_out" in block("llm-proxy-live") and "profiles: [live]" in block("llm-proxy-live")


def test_dockerfiles_exist():
    for svc in ("llm-proxy", "agent", "edge-course", "tools", "attacker-sink"):
        assert os.path.exists(os.path.join(ROOT, "services", svc, "Dockerfile"))
