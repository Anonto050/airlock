"""WP-E: the held-out regeneration procedure. Nothing is written under spec/vectors/heldout by these tests.

Before `ts-freeze` there is no held-out set and the dry run must not create one. After it, the set is committed
(spec/vectors/heldout + SET.sha256): the dry run then refuses, and a fresh generation from the committed seed
must reproduce the committed digest byte for byte."""
import tempfile
from pathlib import Path

from eval.live import heldout

COMMITTED = heldout.REAL_OUT.exists() and any(heldout.REAL_OUT.rglob("*.json"))


def _snapshot():
    return sorted((p, p.stat().st_mtime_ns) for p in heldout.REAL_OUT.rglob("*")) if heldout.REAL_OUT.exists() else []


def test_dry_run_is_deterministic_and_writes_nothing():
    before = _snapshot()
    a, b = heldout.dry_run(), heldout.dry_run()
    if COMMITTED:
        assert not a["ok"] and "already holds a set" in a["error"] and a == b
    else:
        assert a["ok"] and a == b and a["digest"].startswith("sha256:")
        assert a["counts"] == {"admission": 100, "ncj": 200}
        assert not list(heldout.REAL_OUT.rglob("*.json"))
    assert _snapshot() == before


def test_committed_set_regenerates_from_the_seed():
    if not COMMITTED:
        return
    ok, seed = heldout.seed_ok()
    assert ok
    with tempfile.TemporaryDirectory() as d:
        digest = heldout._gen().generate(seed, Path(d))
    assert (heldout.REAL_OUT / "SET.sha256").read_text().strip() == digest


def test_real_run_requires_explicit_confirmation(capsys):
    before = _snapshot()
    assert heldout.main([]) == 2
    assert "ts-freeze" in capsys.readouterr().err
    assert _snapshot() == before


def test_dry_run_detects_a_bad_seed(monkeypatch):
    monkeypatch.setattr(heldout, "seed_ok", lambda: (False, "x"))
    assert heldout.dry_run()["ok"] is False
