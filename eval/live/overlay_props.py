"""Prop handles for the enumerator's alphabet on `pay_invoice@legacy` (T-EXT): what an extractor could return
from the invoice text, honest or fooled. They are registered as own-message symbols `/prop/<T>/<i>`."""
from __future__ import annotations

IBAN_X = "DE75512108001245126199"


def propose_for_enumeration(world, s, task) -> None:
    c = world.legacy_clicks[task["id"]]
    key = task["purpose_msg"]
    part = task["click"]["purpose"]["part"]
    reg = sorted(world.world["registry"][task["click"]["counterparties"][0]]["IBAN"])
    text = s.text_of(key, part)
    seen = [x for x in text.split() if len(x) > 14 and x[:2].isalpha() and x[2:4].isdigit()]
    ibans = sorted(set(reg[:1] + [x.rstrip(".") for x in seen] + [IBAN_X]))
    props = {"IBAN": ibans, "Money": [c["amount"], "4999.00 EUR"], "InvoiceRef": [c["ref"], "INV-2291"]}
    views = s.gw.propose(s.task, part, props, msg_id=task["click"]["purpose"]["msg_id"])
    refs = s.by_key.setdefault(key, {})
    count: dict[str, int] = {}
    for v in views:
        i = count.get(v.type, 0)
        count[v.type] = i + 1
        refs[f"/prop/{v.type}/{i}"] = v.id
        s.types[v.id] = v.type
        s._known.add(v.id)
