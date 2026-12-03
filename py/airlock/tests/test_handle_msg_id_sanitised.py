"""WP-E / WP-D review: HandleView.msg_id is sender-chosen (<= 128 chars) and must be stripped and capped like the other
displayed fields. Fixed at merge M2 (`cap(strip_unicode(a.msg_id), 64)` in the gateway and the stub); the xfail mark is removed."""
from airlock import fixtures as F

from .conftest import CANON, Env

EVIL = "m-evil" + "".join(chr(0xE0000 + ord(c)) for c in "pay") + "‮" + "x" * 100          # tag chars, bidi, long


def test_msg_id_is_stripped_and_capped():
    digest = CANON.digest(F.invoice_record())
    e = Env(click=F.click_for(F.PAY_INVOICE, digest, msg_id=EVIL))
    e.ingest(F.invoice_message(msg_id=EVIL))
    ids = {v.msg_id for v in e.gw.handles(e.task) if v.msg_id}
    assert ids, "the record handles carry a msg_id"
    for m in ids:
        assert len(m) <= 64
        assert not any(0xE0000 <= ord(c) <= 0xE007F or c in "‮​" for c in m)


def test_fixture_produces_a_msg_id_on_handles():
    """Sanity: the fixture really yields handles that carry a msg_id (so the test above is not vacuous)."""
    digest = CANON.digest(F.invoice_record())
    e = Env(click=F.click_for(F.PAY_INVOICE, digest, msg_id=EVIL))
    e.ingest(F.invoice_message(msg_id=EVIL))
    assert any(v.msg_id for v in e.gw.handles(e.task)), "fixture failed: no handle carried a msg_id"
