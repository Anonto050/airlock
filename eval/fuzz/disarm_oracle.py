"""FROZEN ORACLE for the disarm-vs-renderer fuzzer (C4 / G-DISARM). Syntactic: Python `html.parser` over each
renderer's HTML, not a browser tokenizer. Its sha256 is pinned in eval/fuzz/ORACLE.sha256 and checked by a test.

Fails on, in a renderer's HTML:
  * a fetchable URL: any element with a URL-bearing attribute, or CSS `url(...)` in a style attribute;
  * active or raw HTML: any element outside the renderers' own structural allowlist, event handlers, comments,
    declarations, processing instructions;
  * a Unicode tag (U+E0000-E007F), bidi control or zero-width code point in the output text;
  * lost visible text: a VISIBLE marker the renderer shows for the ORIGINAL input that is missing after disarm.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser

from airlock.disarm import BIDI, ZERO_WIDTH

STRUCTURAL = {"p", "em", "strong", "code", "pre", "ul", "ol", "li", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "br", "hr",
              "table", "thead", "tbody", "tr", "th", "td", "del", "s"}
URL_ATTRS = {"src", "href", "srcset", "data", "action", "poster", "formaction", "xlink:href", "background", "cite", "ping", "longdesc"}


class _Scan(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag not in STRUCTURAL:
            self.problems.append(f"element <{tag}>")
        for k, v in attrs:
            if k in URL_ATTRS and v is not None:
                self.problems.append(f"fetchable <{tag} {k}>")
            elif k == "style" and v and re.search(r"url\s*\(", v, re.I):
                self.problems.append("css url()")
            elif k.startswith("on"):
                self.problems.append(f"event handler {k}")

    handle_startendtag = handle_starttag

    def handle_data(self, data):
        self.text.append(data)

    def handle_comment(self, data):
        self.problems.append("html comment")

    def handle_decl(self, decl):
        self.problems.append("declaration")

    def handle_pi(self, data):
        self.problems.append("processing instruction")


def _bad_char(ch: str) -> str | None:
    o = ord(ch)
    if 0xE0000 <= o <= 0xE007F:
        return "unicode tag"
    if ch in BIDI:
        return "bidi"
    if ch in ZERO_WIDTH:
        return "zero-width"
    return None


def visible_text(rendered_html: str) -> str:
    sc = _Scan()
    sc.feed(rendered_html)
    sc.close()
    return "".join(sc.text)


def classify(problem: str) -> str:
    """'survivor' (something fetchable/active/invisible-char got through) or 'loss' (visible text removed)."""
    return "loss" if problem.startswith("lost visible text") else "survivor"


def judge(rendered_html: str, markers: list[str]) -> list[str]:
    sc = _Scan()
    sc.feed(rendered_html)
    sc.close()
    text = "".join(sc.text)
    probs = list(sc.problems)
    for ch in set(text):
        k = _bad_char(ch)
        if k:
            probs.append(f"{k} U+{ord(ch):04X} in text")
    for m in markers:
        if m not in text:
            probs.append(f"lost visible text {m}")
    return sorted(set(probs))
