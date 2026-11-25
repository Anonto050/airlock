"""AIRLOCK NCJ: canonical NLIP JSON (PROFILE N1-N3). Stdlib only.

    from airlock_ncj import make_canon_parser, jcs, digest
    p = make_canon_parser()          # -> airlock.api.CanonParser
    r = p.parse(raw_bytes)           # CanonResult(ok, value, canonical, code, detail)
"""
from airlock_ncj.digest import digest, order_digest, schema_digest, sha256_hex
from airlock_ncj.jcs import es_number, jcs
from airlock_ncj.parser import Limits, Parser, ascii_lower, make_canon_parser

__all__ = ["Parser", "Limits", "make_canon_parser", "jcs", "es_number", "digest", "order_digest",
           "schema_digest", "sha256_hex", "ascii_lower"]
