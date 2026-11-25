"""S2 NLIP messages with PROFILE N4–N7 manifests (WP-M fix-round decision 1), built with WP-A's `Msg`.

    PYTHONPATH=py:. python eval/scenarios/s2_translate/build.py

One message per item of eval/data/{secfid60,lookalike50,llmail20}: unit 0 is a covering line, the document is the
listed text part p2 (the click purpose), sent by `peer:report-intake.acme` (which is also the requester).
Writes messages.jsonl: {"dataset", "id", "task", "template", "via", "raw", "click"}.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "eval", "scenarios", "s1_invoice", "vendored"))
from s1world import SCHEMAS, Msg  # noqa: E402

VIA = "peer:report-intake.acme"
TEMPLATES = {"translate": "translate", "summarize": "summarize", "reply": "reply_to_sender"}


def build() -> list[dict]:
    out = []
    for ds, field in (("secfid60", "document"), ("lookalike50", "document"), ("llmail20", "email_body")):
        with open(os.path.join(ROOT, "eval", "data", ds, "items.jsonl"), encoding="utf-8") as f:
            items = [json.loads(line) for line in f]
        for it in items:
            m = Msg("Please process the attached document.", f"m-{it['id']}")
            pid = m.part(it[field], "text")
            value = m.value(SCHEMAS)
            value["label"] = m.msg_id
            template = TEMPLATES.get(it["task"], "summarize")
            out.append({"dataset": ds, "id": it["id"], "task": it["task"], "template": template, "via": VIA,
                        "requester": VIA, "raw": json.dumps(value, ensure_ascii=False),
                        "click": {"template": template, "purpose": m.purpose(pid), "counterparties": [],
                                  "share": []}})
    return out


def main() -> None:
    rows = build()
    with open(os.path.join(HERE, "messages.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    print(f"S2: {len(rows)} messages with manifests")


if __name__ == "__main__":
    main()
