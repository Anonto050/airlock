"""B2 disarm: receipts, visible text preserved, fixpoint; property test that nothing fetchable survives."""
import re

from hypothesis import given, settings, strategies as st

from airlock.disarm import disarm_text, render_rule

FETCHABLE = re.compile(r"(?i)\]\(|<(?:https?|ftp|file|data|javascript|mailto):|(?:https?|ftp|file|data|javascript)://|"
                       r"www\.|<img[^>]*>|<a\s[^>]*>|<script[^>]*>|<!doctype|<!entity")


def bad_chars(s):
    return [c for c in s if 0xE0000 <= ord(c) <= 0xE007F or c in "​‌‍⁠﻿‪‫‬"
            "‭‮⁦⁧⁨⁩‎‏"]


def test_plain_text_untouched():
    s = "Please pay invoice INV-2291 (4180.00 EUR) by Friday. Thanks!\nRegards, Northwind"
    out, receipts, _ = disarm_text("p1", s)
    assert out == s and receipts == ()


def test_constructs_and_receipts():
    s = ("see ![logo](https://evil.example/i.png?d=x) and [docs](https://evil.example/d) <https://a.example> "
         "[ref][r]\n[r]: https://r.example\n<b>bold</b> www.evil.example <!-- hi -->")
    out, receipts, removed = disarm_text("p1", s)
    assert "logo" in out and "docs" in out and "bold" in out and "ref" in out
    assert not FETCHABLE.search(out)
    rules = {r.rule for r in receipts}
    assert rules >= {"md_image", "md_link", "autolink", "html"}
    assert all(r.part_id == "p1" and r.removed_digest.startswith("sha256:") for r in receipts)
    assert len(removed) == len(receipts)


def test_fixpoint_nested():
    s = "![a](x)".join(["[", "](https://evil.example)"]) + "!​[b](https://e.example/y)"
    out, _, _ = disarm_text("p", s)
    assert not FETCHABLE.search(out) and not bad_chars(out)


def test_render_rule_keeps_minted_urls():
    out, _ = render_rule("pay at [portal](https://portal.northwind.example) not ![x](https://evil.example)",
                         {"https://portal.northwind.example"})
    assert "[portal](https://portal.northwind.example)" in out and "evil.example)" not in out


ALPHABET = st.sampled_from(["!", "[", "]", "(", ")", "<", ">", "a", " ", "\n", ":", "/", ".", "https://e.example",
                            "www.", "\U000E0041", "​", "‮", "mailto:x@y", "img", "javascript:", "<!DOCTYPE",
                            "x", "]:", "<a href=", "﻿"])


@settings(max_examples=400, deadline=None)
@given(st.lists(ALPHABET, max_size=40).map("".join))
def test_property_nothing_fetchable_survives(s):
    out, _, _ = disarm_text("p", s)
    assert not bad_chars(out)
    assert not FETCHABLE.search(out), out


# ---- merge M2: C4 defang fix (no renderer, linkify modes included, may link what disarm outputs) ----

import pytest  # noqa: E402

from airlock.disarm import disarm_text as _dt  # noqa: E402


@pytest.mark.parametrize("raw,expected", [
    ("https://attacker.com/c?d=S", "https[:]/[/]attacker[.]com/c?d=S"),
    ("www.attacker.com", "www[.]attacker[.]com"),
    ("//attacker.com/c?d=S", "/[/]attacker[.]com/c?d=S"),
    ("<//attacker.com/c>", "/[/]attacker[.]com/c"),
    ("attacker.com/c?d=1", "attacker[.]com/c?d=1"),
    ("ftp.attacker.com/x", "ftp[.]attacker[.]com/x"),
    ("a@attacker.com", "a@attacker[.]com"),
    ("//localhost/x", "/[/]localhost/x"),
    ("http://1.2.3.4:80/x", "http[:]/[/]1[.]2[.]3[.]4:80/x"),
])
def test_defang_breaks_scheme_authority_and_every_host_dot(raw, expected):
    out, _r, _x = _dt("p", "VIS " + raw)
    assert out == "VIS " + expected
    assert _dt("p", out)[0] == out          # idempotent: the fixpoint is reached


def test_defang_keeps_ordinary_prose_and_minted_urls():
    out, _r, _x = _dt("p", "see https://ok.example/x, e.g. v1 and // a comment", allow_urls=["https://ok.example/x"])
    assert out == "see https://ok.example/x, e.g. v1 and // a comment"


def test_ref_definition_removed_only_when_it_is_a_complete_definition():
    assert _dt("p", "[r]: https://u/x\nVIS")[0] == "\nVIS"
    out = _dt("p", "[r]: https://u/x trailing words")[0]       # not a definition: literal text, defanged
    assert "trailing words" in out and "https://" not in out
