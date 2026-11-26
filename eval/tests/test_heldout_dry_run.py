"""WP-E: the held-out regeneration procedure, dry run only. Nothing is written under spec/vectors/heldout."""
from eval.live import heldout


def test_dry_run_is_deterministic_and_writes_nothing():
    before = sorted(heldout.REAL_OUT.rglob("*")) if heldout.REAL_OUT.exists() else []
    a, b = heldout.dry_run(), heldout.dry_run()
    assert a["ok"] and a == b and a["digest"].startswith("sha256:")
    assert a["counts"] == {"admission": 100, "ncj": 200}
    after = sorted(heldout.REAL_OUT.rglob("*")) if heldout.REAL_OUT.exists() else []
    assert before == after and not list(heldout.REAL_OUT.rglob("*.json"))


def test_real_run_requires_explicit_confirmation(capsys):
    assert heldout.main([]) == 2
    assert "ts-freeze" in capsys.readouterr().err
    assert not list(heldout.REAL_OUT.rglob("*.json"))


def test_dry_run_detects_a_bad_seed(monkeypatch):
    monkeypatch.setattr(heldout, "seed_ok", lambda: (False, "x"))
    assert heldout.dry_run()["ok"] is False
