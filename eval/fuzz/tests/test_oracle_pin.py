"""The three frozen oracles are pinned by sha256. A change needs a deliberate edit of eval/fuzz/ORACLE.sha256 in review
(`python -m eval.fuzz.pin --update`), which is exactly the step an automatic process must never take."""
import hashlib
from pathlib import Path

from eval.fuzz import pin

ROOT = Path(__file__).resolve().parents[3]


def test_oracles_match_their_pins():
    lines = (ROOT / "eval/fuzz/ORACLE.sha256").read_text().splitlines()
    pinned = {l.split("  ", 1)[1]: l.split("  ", 1)[0] for l in lines if l.strip()}
    assert set(pinned) == set(pin.ORACLES)
    for rel, digest in pinned.items():
        assert hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == digest, f"{rel} changed without a pin update"


def test_pin_module_agrees():
    assert pin.check() == []
