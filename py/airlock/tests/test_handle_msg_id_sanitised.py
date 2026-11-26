"""WP-E / WP-D review: HandleView.msg_id is sender-chosen (<= 128 chars) and must be stripped and capped like the other
displayed fields. The gateway belongs to WP-M, so this is xfail(strict) until the one-line fix lands
(`cap(strip_unicode(a.msg_id), 64)` at gateway.py:433; description in docs-dev/contract-requests/wp-e.md). When it
lands, strict xfail turns this test red until the marker is removed."""
import pytest

from airlock import fixtures as F

from .conftest import CANON, Env

EVIL = "m-evil" + "".join(chr(0xE0000 + ord(c)) for c in "pay") + "‮" + "x" * 100          # tag chars, bidi, long


@pytest.mark.xfail(strict=True, reason="gateway.py:433 exposes a.msg_id raw; fix is cap(strip_unicode(...), 64) (WP-M)")
def test_msg_id_is_stripped_and_capped():
    digest = CANON.digest(F.invoice_record())
    e = Env(click=F.click_for(F.PAY_INVOICE, digest, msg_id=EVIL))
    e.ingest(F.invoice_message(msg_id=EVIL))
    ids = {v.msg_id for v in e.gw.handles(e.task) if v.msg_id}
    assert ids, "the record handles carry a msg_id"
    for m in ids:
        assert len(m) <= 64
        assert not any(0xE0000 <= ord(c) <= 0xE007F or c in "‮​" for c in m)


def test_unsanitised_msg_id_is_what_the_review_saw():
    """Pins the current (unfixed) behaviour so the xfail above is a real signal, not a broken fixture."""
    digest = CANON.digest(F.invoice_record())
    e = Env(click=F.click_for(F.PAY_INVOICE, digest, msg_id=EVIL))
    e.ingest(F.invoice_message(msg_id=EVIL))
    ids = {v.msg_id for v in e.gw.handles(e.task) if v.msg_id}
    assert ids, "fixture failed: no handle carried the evil msg_id"
