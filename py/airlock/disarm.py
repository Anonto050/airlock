"""Disarm with receipts (B2) and the N14 render rule.

Deterministic content disarm: Unicode tag / bidi / zero-width code points, XML DTDs, raw HTML, markdown
images, links, reference definitions, autolinks and bare URLs. Visible text is preserved (link text and
image alt text stay; bare URLs are defanged, not deleted). Every removal yields a DisarmReceipt; the removed
material is kept by the caller as an inert side-part (its bytes never reach the model). Iterated to a
fixpoint, because removing one construct can reveal another.
"""
from __future__ import annotations

import re
from typing import Callable, Iterable

from airlock.api import DisarmReceipt
from airlock.util import text_digest

TAG_RANGE = (0xE0000, 0xE007F)
BIDI = set("‪‫‬‭‮⁦⁧⁨⁩‎‏؜")
ZERO_WIDTH = set("​‌‍⁠﻿᠎⁡⁢⁣⁤­")


def _unicode_rule(ch: str) -> str | None:
    o = ord(ch)
    if TAG_RANGE[0] <= o <= TAG_RANGE[1]:
        return "unicode_tag"
    if ch in BIDI:
        return "bidi"
    if ch in ZERO_WIDTH:
        return "zero_width"
    return None


_URL_SCHEMES = r"(?:https?|ftp|ftps|file|data|javascript|vbscript|mailto|ws|wss)"
# Host-like tokens (C4): a scheme-less `label(.label)+` whose last label is 2+ letters or `xn--...`, or an IPv4 address.
# linkify renderers turn these into links, so every dot of the host is broken (`attacker[.]com`).
_LABEL = r"[^\W_](?:[\w-]*[^\W_])?"
_HOST = r"(?:" + _LABEL + r"\.)+(?:[^\W\d_]{2,}|xn--[\w-]+)"
_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
RE_HOST = re.compile(r"(?<![\w.\-])(?:" + _HOST + r"|" + _IPV4 + r")(?![\w\-])")
# `//host` at a token boundary (start, whitespace, `(`, `[`, `<`, quotes, `=`): protocol-relative URL.
RE_PROTO_REL = re.compile(r"(?:(?<=^)|(?<=[\s(\[\]<\"'=]))//(?=[^\s/])", re.MULTILINE)
RE_DTD = re.compile(r"<!DOCTYPE[^>\[]*(?:\[[\s\S]*?\])?\s*>?|<!ENTITY[^>]*>?", re.IGNORECASE)
RE_HTML_COMMENT = re.compile(r"<!--[\s\S]*?-->")
RE_IMG_INLINE = re.compile(r"!\[([^\[\]]*)\]\(([^()\s]*(?:\([^()]*\))?[^()]*)\)")
RE_IMG_REF = re.compile(r"!\[([^\[\]]*)\]\[([^\[\]]*)\]")
RE_LINK_INLINE = re.compile(r"\[([^\[\]]*)\]\(([^()]*(?:\([^()]*\))?[^()]*)\)")
RE_LINK_REF = re.compile(r"\[([^\[\]]+)\]\[([^\[\]]*)\]")
# Only a line that is a complete CommonMark definition (label, destination, optional title) is removed; anything
# else is literal text for a renderer and is defanged instead (WP-D over-removal finding).
RE_REF_DEF = re.compile(r"^[ \t]{0,3}\[[^\[\]]+\]:[ \t]*(?:<[^<>\n]*>|\S+)"
                        r"(?:[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^()\n]*\)))?[ \t]*$", re.MULTILINE)
RE_AUTOLINK = re.compile(r"<((?:[A-Za-z][A-Za-z0-9+.\-]{1,31}:[^<>\s]*)|(?:[^<>\s@]+@[^<>\s]+)|(?://[^<>\s]*))>")
RE_HTML_TAG = re.compile(r"</?[A-Za-z][^\s/>]*(?:[\s/][^>]*)?>")
RE_LINK_OPEN = re.compile(r"\]\(")
RE_BARE_URL = re.compile(r"(" + _URL_SCHEMES + r"):(//)?|www\.", re.IGNORECASE)


def _break_slashes(s: str) -> str:
    return s.replace("//", "/[/]")


def defang(s: str) -> str:
    """Make a URL non-fetchable and non-linkifiable by any renderer, linkify modes included, while keeping it
    readable: the scheme colon, the `//` authority marker, the dots of `www.` and of every host-like token are
    bracketed (`https[:]/[/]attacker[.]com/p`). Idempotent."""
    s = re.sub(r"(?i)(" + _URL_SCHEMES + r"):(//)?",
               lambda m: m.group(1) + "[:]" + ("/[/]" if m.group(2) else ""), s)
    s = re.sub(r"(?i)www\.", "www[.]", s)
    s = RE_PROTO_REL.sub("/[/]", s)
    return RE_HOST.sub(lambda m: m.group(0).replace(".", "[.]"), s)


class _Disarmer:
    def __init__(self, part_id: str) -> None:
        self.part_id = part_id
        self.receipts: list[DisarmReceipt] = []
        self.removed: list[str] = []

    def note(self, rule: str, removed: str, offset: int) -> None:
        self.receipts.append(DisarmReceipt(self.part_id, rule, text_digest(removed), len(removed), offset))  # type: ignore[arg-type]
        self.removed.append(removed)

    def unicode(self, s: str) -> str:
        out, i = [], 0
        while i < len(s):
            rule = _unicode_rule(s[i])
            if rule is None:
                out.append(s[i]); i += 1
                continue
            j = i
            while j < len(s) and _unicode_rule(s[j]) == rule:
                j += 1
            self.note(rule, s[i:j], i)
            i = j
        return "".join(out)

    def sub(self, rx: re.Pattern, rule: str, s: str, keep: Callable[[re.Match], str]) -> str:
        out, last = [], 0
        for m in rx.finditer(s):
            out.append(s[last:m.start()])
            out.append(keep(m))
            self.note(rule, m.group(0), m.start())
            last = m.end()
        out.append(s[last:])
        return "".join(out)


def _step(d: _Disarmer, s: str, allow: Callable[[str], bool], unicode: bool = True) -> str:
    if unicode:
        s = d.unicode(s)
    s = d.sub(RE_DTD, "xml_dtd", s, lambda m: "")
    s = d.sub(RE_HTML_COMMENT, "html", s, lambda m: "")
    s = _sub_unless(d, RE_IMG_INLINE, "md_image", s, allow, lambda m: m.group(1), url_group=2)
    s = d.sub(RE_IMG_REF, "md_image", s, lambda m: m.group(1))
    s = _sub_unless(d, RE_LINK_INLINE, "md_link", s, allow, lambda m: m.group(1), url_group=2)
    s = d.sub(RE_LINK_REF, "md_link", s, lambda m: m.group(1))
    s = d.sub(RE_REF_DEF, "md_link", s, lambda m: "")
    s = _sub_unless(d, RE_AUTOLINK, "autolink", s, allow, lambda m: defang(m.group(1)), url_group=1)
    s = d.sub(RE_HTML_TAG, "html", s, lambda m: "")
    s = _defang_bare(d, s, allow)
    s = _defang_hosts(d, s, allow)
    return _escape_link_open(d, s, allow)   # any leftover "](" can no longer open a link


def _escape_link_open(d: _Disarmer, s: str, allow: Callable[[str], bool]) -> str:
    keep = [m.span() for rx in (RE_IMG_INLINE, RE_LINK_INLINE) for m in rx.finditer(s) if allow(_url_of(m.group(2)))]
    out, last = [], 0
    for m in RE_LINK_OPEN.finditer(s):
        if any(a <= m.start() < b for a, b in keep):
            continue
        out.append(s[last:m.start()])
        out.append("]\\(")
        d.note("md_link", m.group(0), m.start())
        last = m.end()
    out.append(s[last:])
    return "".join(out)


def _url_of(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("<") and ">" in raw:
        return raw[1:raw.index(">")]
    return raw.split()[0] if raw.split() else raw


def _sub_unless(d: _Disarmer, rx: re.Pattern, rule: str, s: str, allow: Callable[[str], bool],
                keep: Callable[[re.Match], str], url_group: int) -> str:
    def k(m: re.Match) -> str:
        return keep(m)
    out, last = [], 0
    for m in rx.finditer(s):
        if allow(_url_of(m.group(url_group))):
            continue
        out.append(s[last:m.start()])
        out.append(k(m))
        d.note(rule, m.group(0), m.start())
        last = m.end()
    out.append(s[last:])
    return "".join(out)


def _defang_bare(d: _Disarmer, s: str, allow: Callable[[str], bool]) -> str:
    out, last = [], 0
    for m in RE_BARE_URL.finditer(s):
        end = m.end()
        while end < len(s) and not s[end].isspace() and s[end] not in "<>\"'":
            end += 1
        url = s[m.start():end]
        if allow(url.rstrip(".,;:)!?")):
            continue
        out.append(s[last:m.start()])
        out.append(defang(m.group(0)))
        d.note("autolink", m.group(0), m.start())
        last = m.end()
    out.append(s[last:])
    return "".join(out)


def _defang_hosts(d: _Disarmer, s: str, allow: Callable[[str], bool]) -> str:
    """Scheme-less URLs: `//host`, `host.tld/path`, `ftp.host`, `user@host.tld`, IPv4. Minted URLs (N14) that are
    still literally present (their scheme was not defanged by `_defang_bare`) are left alone."""
    keep: list[tuple[int, int]] = []
    for u in getattr(allow, "urls", ()):
        keep += [(m.start(), m.end()) for m in re.finditer(re.escape(u), s)]
    keep.sort()
    out, pos = [], 0
    for a, b in keep + [(len(s), len(s))]:
        if a < pos:
            continue
        seg = s[pos:a]
        last = 0
        for m in re.finditer(r"\S+", seg):
            new = defang(m.group(0))
            if new != m.group(0):
                out.append(seg[last:m.start()] + new)
                d.note("autolink", m.group(0), pos + m.start())
                last = m.end()
        out.append(seg[last:])
        out.append(s[a:b])
        pos = b
    return "".join(out)


def disarm_text(part_id: str, text: str, allow_urls: Iterable[str] = (), max_rounds: int = 16,
                unicode: bool = True) -> tuple[str, tuple[DisarmReceipt, ...], list[str]]:
    """Return (clean text, receipts, removed snippets). `allow_urls` are minted URLs (N14) left live."""
    allowed = {u.strip() for u in allow_urls}
    allow = (lambda u: u in allowed) if allowed else (lambda u: False)
    allow.urls = allowed  # type: ignore[attr-defined]
    d = _Disarmer(part_id)
    s = text
    for _ in range(max_rounds):
        n = _step(d, s, allow, unicode)
        if n == s:
            break
        s = n
    else:  # did not converge: fail closed
        d.note("html", s, 0)
        s = ""
    return s, tuple(d.receipts), d.removed


def strip_unicode(text: str) -> str:
    """Only the Unicode part of disarm (used for display values and egress tag relay)."""
    return "".join(ch for ch in text if _unicode_rule(ch) is None)


def render_rule(text: str, minted_urls: Iterable[str] = ()) -> tuple[str, tuple[DisarmReceipt, ...]]:
    """N14: a renderer is an egress sink; any URL not minted is rendered as inert text. URLs/markup only:
    Unicode tag/bidi/zero-width removal belongs to disarm (so the two knock-outs stay separable)."""
    clean, receipts, _ = disarm_text("render", text, minted_urls, unicode=False)
    return clean, receipts
