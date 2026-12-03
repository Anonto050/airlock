"""Four interpretations of one NLIP byte string (A6).

Each adapter maps raw bytes to a `Verdict(accept, meaning, error)`. `meaning` is the envelope as that parser's
consumer would read it, projected onto {messagetype, format, subformat, content, label, submessages[...]}
(absent fields omitted), so two parsers *mean the same message* iff their meanings are equal.

- `official`: nlip_sdk 0.1.3 `NLIP_Message` (Apache-2.0), fed `json.loads(body)` as FastAPI does;
- `annex_a`:  ECMA-430 Annex A JSON Schema (documents/specification/nlip.json), case-sensitive, and a consumer
              that reads the PascalCase members the schema validated;
- `course`:   the UIUC course SDK `NLIPMessage` (MIT), case-insensitive keys, extra=forbid;
- `ncj`:      AIRLOCK NCJ (N1-N3), projected onto the envelope.

Both SDKs import as `nlip_sdk`; we never import them by package name. Each model file is loaded by path under a
private module name (each is a single self-contained module that needs only pydantic), so they coexist in one
interpreter. Third-party code is read from the repo-local third_party/ folder (git-ignored; override with
AIRLOCK_THIRD_PARTY). An adapter whose dependency is missing reports `available = False` and is skipped.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

THIRD_PARTY = Path(os.environ.get("AIRLOCK_THIRD_PARTY", Path(__file__).resolve().parents[2] / "third_party"))
OFFICIAL_MODEL = THIRD_PARTY / "nlip_sdk" / "nlip_sdk" / "nlip.py"
COURSE_MODEL = THIRD_PARTY / "uiuc" / "NLIP-security-extensions" / "nlip_sdk" / "nlip.py"
ANNEX_A = THIRD_PARTY / "documents" / "specification" / "nlip.json"
FIELDS = ("messagetype", "format", "subformat", "content", "label")


@dataclass(frozen=True)
class Verdict:
    accept: bool
    meaning: Any = None
    error: str = ""


def project(msg: dict, top: bool = True) -> dict:
    """ECMA-430 §5: a message has messagetype/format/subformat/content/submessages; a submessage has
    label/format/subformat/content only (anything nested deeper is not part of the envelope)."""
    out = {k: msg[k] for k in FIELDS if msg.get(k) is not None}
    if hasattr(out.get("format"), "value"):
        out["format"] = out["format"].value
    subs = msg.get("submessages") if top else None
    if subs:
        out["submessages"] = [project(s, top=False) for s in subs]
    return out


def _load_module(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        del sys.modules[name]
        raise
    return mod


class Adapter:
    name = "?"
    available = True
    why_unavailable = ""

    def interpret(self, raw: bytes) -> Verdict:          # pragma: no cover - interface
        raise NotImplementedError


def _loads(raw: bytes) -> Any:
    """What FastAPI's Request.json() does: json.loads, last duplicate wins, NaN accepted."""
    return json.loads(raw)


class OfficialSDK(Adapter):
    name = "official"

    def __init__(self) -> None:
        try:
            self.mod = _load_module("_airlock_conform_official_nlip", OFFICIAL_MODEL)
        except Exception as e:  # noqa: BLE001
            self.available, self.why_unavailable = False, f"{type(e).__name__}: {e}"

    def interpret(self, raw: bytes) -> Verdict:
        try:
            m = self.mod.NLIP_Message.model_validate(_loads(raw))
        except Exception as e:  # noqa: BLE001
            return Verdict(False, None, type(e).__name__)
        return Verdict(True, project(m.model_dump(exclude_none=True, mode="json")))


class CourseSDK(Adapter):
    name = "course"

    def __init__(self) -> None:
        try:
            self.mod = _load_module("_airlock_conform_course_nlip", COURSE_MODEL)
        except Exception as e:  # noqa: BLE001
            self.available, self.why_unavailable = False, f"{type(e).__name__}: {e}"

    def interpret(self, raw: bytes) -> Verdict:
        try:
            m = self.mod.NLIPMessage.model_validate(_loads(raw))
        except Exception as e:  # noqa: BLE001
            return Verdict(False, None, type(e).__name__)
        d = m.model_dump(exclude_none=True, mode="json")
        return Verdict(True, project(d))


class AnnexA(Adapter):
    name = "annex_a"

    def __init__(self) -> None:
        try:
            from jsonschema import Draft202012Validator
            self.v = Draft202012Validator(json.loads(ANNEX_A.read_text()))
        except Exception as e:  # noqa: BLE001
            self.available, self.why_unavailable = False, f"{type(e).__name__}: {e}"

    @staticmethod
    def _read(d: dict) -> dict:
        m = {"MessageType": "messagetype", "Format": "format", "Subformat": "subformat", "Content": "content",
             "Label": "label"}
        out = {m[k]: v for k, v in d.items() if k in m and v is not None}
        if d.get("Submessages"):
            out["submessages"] = [AnnexA._read(s) for s in d["Submessages"]]
        return out

    def interpret(self, raw: bytes) -> Verdict:
        try:
            d = _loads(raw)
        except Exception as e:  # noqa: BLE001
            return Verdict(False, None, type(e).__name__)
        err = next(iter(self.v.iter_errors(d)), None)
        if err is not None:
            return Verdict(False, None, "schema: " + err.message[:80])
        return Verdict(True, project(self._read(d)))


class NCJ(Adapter):
    name = "ncj"

    def __init__(self) -> None:
        from airlock_ncj import make_canon_parser
        self.p = make_canon_parser()

    def interpret(self, raw: bytes) -> Verdict:
        r = self.p.parse(raw)
        if not r.ok:
            return Verdict(False, None, r.code.value)
        return Verdict(True, project(r.value))


def default_adapters() -> list[Adapter]:
    return [AnnexA(), OfficialSDK(), CourseSDK(), NCJ()]
