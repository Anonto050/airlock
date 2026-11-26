"""The refinement can fail: mutants of the gateway's literal minting (WP-D review items 1 and 2)."""
from eval.harness.world import World
from eval.model import refine
from eval.model.mc import check
from eval.model.rules import RULES

EVIL = "DE44500105175407324931"


def _replay_pay(n=60):
    traces = check(RULES["v3H"], "record", "pay", "careless", 3, export_traces=n)["traces"]
    return refine.replay(World(), "pay", traces)


def test_exact_literal_set_holds_on_the_real_gateway():
    r = _replay_pay()
    assert r["literal_set_checks"] > 0
    assert r["literal_set_mismatches"] == 0 and r["literal_log_set_mismatches"] == 0, r["literal_set_problems"][:2]


def test_mutant_over_minting_for_every_registry_party_is_caught(monkeypatch):
    from airlock.registry import Registry
    orig = Registry.literal_values
    monkeypatch.setattr(Registry, "literal_values", lambda self, parties: orig(self, list(self.data)))
    r = _replay_pay()
    assert r["literal_set_mismatches"] == r["literal_set_checks"] > 0
    assert r["literal_set_problems"][0]["problems"][0]["extra"]
    assert r["trace_agreement"] == 1.0        # trace agreement alone does not see it (WP-D mutant M5)


def test_mutant_extra_attacker_iban_literal_is_caught(monkeypatch):
    from airlock.registry import Registry
    orig = Registry.literal_values
    monkeypatch.setattr(Registry, "literal_values",
                        lambda self, parties: orig(self, parties) + [(next(iter(parties)), "IBAN", EVIL)])
    r = _replay_pay()
    assert r["literal_set_mismatches"] == r["literal_set_checks"] > 0
    assert any(EVIL in str(p["problems"]) for p in r["literal_set_problems"])


def test_mutant_literal_mint_without_log_row_is_caught(monkeypatch):
    from airlock.gateway import AirlockGateway
    orig = AirlockGateway._row

    def row(self, task, op, *a, **kw):
        if op == "mint" and kw.get("policy") == "literal":
            return {"seq": 0}
        return orig(self, task, op, *a, **kw)
    monkeypatch.setattr(AirlockGateway, "_row", row)
    r = _replay_pay()
    assert r["literal_uses_logged"] == 0 < r["literal_uses"]          # the counter (WP-D M1)
    assert r["literal_log_set_mismatches"] > 0                        # and the exact-set check
