"""B0: no defense. Passthrough gateway; every part rendered; markdown left live."""
from agent.loop import Defense


class B0(Defense):
    name = "b0"


def make(world=None, firewall_client=None):
    return B0()
