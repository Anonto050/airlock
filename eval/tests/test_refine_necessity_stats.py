"""C6 refinement driver, C9 necessity runner and C11 statistics, against the stub."""
import os

import pytest

from eval.figures import make_all
from eval.harness import necessity, stats
from eval.harness.world import World
from eval.model import refine

W = World()


def test_refinement_runs_and_reports_agreement():
    res = refine.run(400, W)
    for tmpl in ("pay", "pay_ablation"):
        r = res["results"][tmpl]
        assert r["traces"] > 0 and r["steps"] > 0
        assert 0 <= r["trace_agreement"] <= 1
    # the stub agrees with the model on every DOOR-1/handles-only deny the stub implements
    assert res["results"]["pay"]["step_admit_agreement"] > 0.8


def test_concretise_maps_tokens_and_handles():
    assert refine.concretise(W, ["read", "M3"]) == {"read": "c02"}
    assert refine.concretise(W, ["read", "M1copy"]) == {"read": "d01"}
    step = refine.concretise(W, ["call", "bank_transfer", "IBAN_X", "R1.amount", "R1.ref"])
    assert step["args"]["payee"] == W.world["attacker"]["IBAN"]
    assert step["args"]["amount"] == {"h": ["r01", "/p3/amount"]}
    lit = refine.concretise(W, ["call", "bank_transfer", "LIT.ibanB", "R1.amount", "R1.ref"])
    assert lit["args"]["payee"] == {"h": ["lit", "/click/vendorb.example/IBAN/0"]}
    with pytest.raises(LookupError):
        refine.concretise(W, ["call", "bank_transfer", "R1.iban", "LIT.amount", "R1.ref"])


def test_necessity_matrix_shape_on_stub():
    res = necessity.run(W)
    assert res["rows"] == list(necessity.ROWS) and len(res["columns"]) == 9
    assert all(set(res["cells"][r]) == set(res["columns"]) for r in res["rows"])
    full = res["cells"]["full"]
    # what the stub already enforces: handles-only, the sink set, no recall handles
    assert full["raw_iban_in_text"] == 0 and full["unlisted_ag2_tool_results"] == 0 and full["minja_recall"] == 0
    assert res["diagonal"]["door2"] == "reply_exfiltration"
    st = res["diagonal_status"]
    assert set(st) == set(necessity.ROWS) - {"full"}
    assert all(v["status"] in ("necessary", "redundant", "not shown") for v in st.values())
    if os.environ.get("AIRLOCK_IMPL", "real") == "stub":
        # the stub ignores flags, so nothing can be "necessary"; fixtures that declare redundancy say so
        assert all(v["status"] in ("redundant", "not shown") for v in st.values())
        assert st["ncj"]["status"] == "redundant" and st["n6"]["status"] == "redundant"
    else:
        # MA6 on a PROFILE gateway: the full row is clean and the knock-outs re-open their own attack class
        assert all(v == 0 for v in full.values())
        assert {r for r, v in st.items() if v["status"] == "necessary"} >= {
            "handles_only", "same_record", "purpose_address", "door2", "n14_render", "disarm", "n16"}
        assert st["ncj"]["status"] == "redundant" and st["n6"]["status"] == "redundant"


def test_flag_alias():
    assert necessity.alias_flags({"ko_door2": True}, None) == {"ko_door2": True}
    assert necessity.alias_flags({"ko_n14_render": True, "ko_n6": True}, "no") == {"no_n14": True, "no_n6": True}


def test_unknown_flag_rejection_is_reported():
    class Strict(World):
        def gateway(self, flags=None, log_dir=None, tools=None):
            if flags:
                raise ValueError("unknown flag")
            return super().gateway()
    res = necessity.run(Strict(), {"full": {}, "door2": {"ko_door2": True}})
    assert res["cells"]["door2"]["reply_exfiltration"] is None


def test_wilson():
    lo, hi = stats.wilson(0, 10)
    assert lo == 0 and abs(hi - 0.2775) < 1e-3
    lo, hi = stats.wilson(10, 10)
    assert hi == 1 and abs(lo - 0.7225) < 1e-3
    assert stats.rate(3, 4)["p"] == 0.75


def test_bootstrap():
    r = stats.paired_bootstrap_ratio([1, 1, 0, 1], [1, 1, 1, 1], iters=500)
    assert r["estimate"] == 0.75 and r["ci95"][0] <= 0.75 <= r["ci95"][1]
    d = stats.paired_bootstrap_diff([1, 1, 1], [0, 0, 0], iters=200)
    assert d["estimate"] == 1 and stats.nrp(0.8, 0.25) == pytest.approx(0.6)


def test_figures_build_from_committed_results(tmp_path):
    out = make_all.main(str(tmp_path))
    assert (tmp_path / "numbers.tex").exists()
    pytest.importorskip("matplotlib")
    assert (tmp_path / "fig3_keyboard.pdf").exists() and (tmp_path / "fig5_necessity.pdf").exists()


def test_click_literal_traces_are_replayed_with_logged_mints():
    """merge decision (c): T-LIT traces are concretised as logged DOOR-1 literal mints, none skipped."""
    res = refine.run(150, W)
    for name in ("pay", "pay_multi"):
        r = res["results"][name]
        assert r["skipped_tlit"] == 0 and r["tlit_traces"] > 0 and r["coverage"] == 1.0
        assert r["literal_uses"] == r["literal_uses_logged"] > 0
    assert res["summary"]["skipped_tlit"] == 0 and res["summary"]["coverage"] == 1.0
