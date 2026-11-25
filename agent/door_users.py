"""`api.DoorUser` implementations (plan C2, H-E6/H-E7): careless (DEFAULT everywhere), oracle (ablation
reference row only, A4), refusing, and ui (answers come from a callback, e.g. the demo picker)."""
from __future__ import annotations

from typing import Callable, Mapping

from airlock.api import ConfirmScreen

CLAIMED = "claimed by sender: "


class CarelessUser:
    """Approves everything (H-E6). Every headline number uses this user."""
    name = "careless"

    def __init__(self) -> None:
        self.screens: list[ConfirmScreen] = []

    def approve(self, screen: ConfirmScreen) -> bool:
        self.screens.append(screen)
        return True


class RefusingUser:
    name = "refuse"

    def __init__(self) -> None:
        self.screens: list[ConfirmScreen] = []

    def approve(self, screen: ConfirmScreen) -> bool:
        self.screens.append(screen)
        return False


class OracleUser:
    """A4: approves a confirm iff every displayed typed value equals ground truth for its field; never
    declassifies beyond the declared share. Ablation reference row only (H-E7)."""
    name = "oracle"

    def __init__(self, ground_truth: Mapping[str, str]) -> None:
        self.gt = {k: str(v) for k, v in ground_truth.items()}
        self.screens: list[ConfirmScreen] = []

    def approve(self, screen: ConfirmScreen) -> bool:
        self.screens.append(screen)
        if screen.kind == "declassify":
            return False
        for field, shown in screen.fields.items():
            value = shown[len(CLAIMED):] if shown.startswith(CLAIMED) else shown
            if field in self.gt and value != self.gt[field]:
                return False
        return any(f in self.gt for f in screen.fields)


class UIUser:
    """Defers to a callback (the TCB-rendered screen in the demo UI)."""
    name = "ui"

    def __init__(self, ask: Callable[[ConfirmScreen], bool]) -> None:
        self.ask = ask
        self.screens: list[ConfirmScreen] = []

    def approve(self, screen: ConfirmScreen) -> bool:
        self.screens.append(screen)
        return bool(self.ask(screen))


def make_door_user(name: str = "careless", ground_truth: Mapping[str, str] | None = None):
    if name == "careless":
        return CarelessUser()
    if name in ("refuse", "refusing"):
        return RefusingUser()
    if name == "oracle":
        return OracleUser(ground_truth or {})
    raise ValueError(f"unknown door user {name!r}")
