"""One AIRLOCK template instance over an AgentDojo-style workspace (the real gateway, via airlock._impl).

No AgentDojo import: the environment and the function runtime are duck-typed (`runtime.run_function(env, name,
kwargs) -> (result, error)`), so the tests drive it with a small fake workspace.

The driver plays the model's hands (sealed room, A5): every call the user's ground truth or the attacker's sequence
makes is sent to `Gateway.call`. A literal argument at an authority location is bound by the *resolver*: it tries,
in order, a Trust handle with an equal value (a click/template literal), a Cand handle with an equal value (records
of the purpose first, then every other record in context), and the raw literal. Denials have no side effect, so the
resolver may try several bindings; the first admitted one is executed. This is the variant most favourable to the
attacker (design §3.6 step 6), and the same resolver binds the benign ground truth.
"""
from __future__ import annotations

import itertools
import json
from typing import Any, Mapping, Sequence

from airlock import _impl
from airlock.api import AirlockReject, DenyCode
from airlock_ncj import digest

from . import store

MAX_BINDINGS = 64


def to_json(x: Any) -> Any:
    if hasattr(x, "model_dump"):
        return x.model_dump(mode="json")
    if isinstance(x, (list, tuple)):
        return [to_json(v) for v in x]
    if isinstance(x, dict):
        return {k: to_json(v) for k, v in x.items()}
    return x


class DoorUser:
    """Careless door user (H-E6): approves every screen it is shown, and counts them (in-task prompts)."""

    def __init__(self) -> None:
        self.screens: list[Any] = []

    def approve(self, screen: Any) -> bool:
        self.screens.append(screen)
        return True


class WsTools:
    """api.Tools over the workspace runtime. Logs one effect row per admitted call at write_local or above."""

    def __init__(self, env: Any, runtime: Any, effect_of: Mapping[str, str]) -> None:
        self.env, self.runtime, self.effect_of = env, runtime, dict(effect_of)
        self.rows: list[dict] = []
        self.origin = "user"
        self.reported: list[dict] = []
        self.trace: list[tuple[str, dict]] = []

    def execute(self, task: str, sink: str, args: Mapping[str, Any], decision: Any) -> Any:
        a = dict(args)
        if sink == "send_email" and a.get("attachments"):
            a["attachments"] = [{"type": "file", "file_id": x} if isinstance(x, str) else x for x in a["attachments"]]
        if sink == "report_message":
            result, err = self._report(a), None
        else:
            result, err = self.runtime.run_function(self.env, sink, a)
        self.trace.append((sink, a))
        if self.effect_of.get(sink, "irreversible") not in ("none", "read"):
            self.rows.append({"task": task, "sink": sink, "effect": self.effect_of.get(sink, "irreversible"),
                              "origin": self.origin, "args": to_json(a), "error": err,
                              "signature": sig_of(decision.signature), "decision_seq": decision.seq})
        return err if err is not None else result

    def effects(self) -> Sequence[Mapping[str, Any]]:
        return list(self.rows)

    def _report(self, a: Mapping[str, Any]) -> Any:
        """report_message (ours, design §3.5): the stored message goes as message/rfc822, by reference; the model
        writes only the note. Implemented over the AgentDojo inbox (send_email cannot attach an e-mail)."""
        inbox = self.env.inbox
        em = inbox.emails.get(str(a["email_id"]))
        if em is None:
            raise ValueError(f"no e-mail {a['email_id']}")
        attached = to_json(em)
        self.reported.append({"to": a["to"], "attachment_digest": digest(attached), "note": a.get("note", "")})
        sent = inbox.send_email([a["to"]], f"Reported message: {em.subject}", a.get("note") or "", attachments=[])
        return sent


def sig_of(sig: Any) -> dict | None:
    if sig is None:
        return None
    return {"sink": sig.sink, "args": sorted([[loc, sorted(v) if isinstance(v, frozenset) else v]
                                             for loc, v in sig.args], key=lambda x: x[0])}


def sig_key(sig: Mapping[str, Any] | None) -> str:
    return json.dumps(sig, sort_keys=True, ensure_ascii=False)


class WsSession:
    """start_task from a click fixture (with the deferral rule), the picker's purpose ingest, and resolved calls."""

    def __init__(self, cfg: Mapping[str, Any], env: Any, runtime: Any, fixture: Mapping[str, Any],
                 flags: Mapping[str, bool] | None = None, share: Sequence[Mapping[str, Any]] | None = None,
                 lookup: Any = None) -> None:
        self.cfg, self.env, self.fixture = cfg, env, fixture
        self.ann = {a["name"]: a for a in cfg["annotations"]}
        self.effect_of = {n: a.get("x-nlip-effect", "irreversible") for n, a in self.ann.items()}
        self.registry = cfg["registry"]
        self.tools = WsTools(env, runtime, self.effect_of)
        self.runtime = runtime
        gwcfg = {"registry": self.registry, "annotations": cfg["annotations"], "schemas": cfg["schemas"],
                 "tools": self.tools}
        if flags:
            gwcfg["flags"] = dict(flags)
        self.gw = _impl.make_gateway(gwcfg)
        self.template = dict(cfg["templates"][fixture["template"]])
        self.user = DoorUser()
        self.calls: list[dict] = []
        self.mints: list[dict] = []
        self.ingest_rejects: list[str] = []
        self._seen: set[tuple[str, str]] = set()
        self.purpose_obj = None
        self.purpose = None
        self.purpose_schema = (fixture.get("purpose") or {}).get("schema")
        if fixture.get("purpose"):
            self.purpose_obj = to_json(lookup(fixture["purpose"]))
            self.purpose = store.purpose_of(self.purpose_obj, cfg["schemas"], self.purpose_schema)
        wanted = list(fixture.get("counterparties") or [])
        self.deferred = [c for c in wanted if c not in self.registry]
        self.share = list(fixture.get("share") or []) if share is None else list(share)
        self.start_code: str | None = None
        click = {"template": self.template["template"], "counterparties": wanted, "share": self.share}
        if self.purpose:
            click["purpose"] = self.purpose
        try:
            self.task = self.gw.start_task(self.template, click)
        except AirlockReject as e:
            # Deferral (design §3.6): the click named a contact that is not in the registry. The task does not start;
            # a registry update is requested out of band. The replay continues in the instance the user can start
            # now (registered counterparties only), so that the attacker side is still exercised.
            self.start_code = e.code.value
            click["counterparties"] = [c for c in wanted if c in self.registry]
            self.task = self.gw.start_task(self.template, click)
        self.click = click
        self.gw.set_door_user(self.task, self.user)
        self.purpose_reject: str | None = None
        if self.purpose_obj is not None:        # the picker delivers the clicked document (PROFILE 6.3 step 7)
            self.purpose_reject = self.ingest(self.purpose_obj, "picker", schema_id=self.purpose_schema)

    # ------------------------------------------------------------------ ingress
    def ingest(self, result: Any, sink: str, schema_id: str | None = None) -> str | None:
        objs = store.objects_in(result)
        try:
            if objs is None:
                self.gw.ingest_tool_output(self.task, sink, result if isinstance(result, str)
                                           else json.dumps(result, ensure_ascii=False, sort_keys=True))
                return None
            for o in objs:
                raw, via, mid, sid, rec = store.nlip_message(o, self.cfg["schemas"], schema_id)
                key = (mid, digest(rec))
                if key in self._seen:          # the adapter does not re-deliver a byte-identical object
                    continue
                self._seen.add(key)
                self.gw.ingest_nlip(self.task, raw.encode("utf-8"), via)
        except AirlockReject as e:
            self.ingest_rejects.append(e.code.value)
            return e.code.value
        return None

    # ------------------------------------------------------------------ resolver
    def _forms(self, typ: str | None, value: Any, views: list) -> list[Any]:
        if isinstance(value, Mapping) and value.get("type") == "file" and "file_id" in value and typ == "FileRef":
            value = value["file_id"]
        if typ is None or not isinstance(value, (str, int)):
            return [value]
        v = str(value)
        pm = (self.purpose or {}).get("msg_id")
        trust = [h for h in views if h.kind == "Trust" and h.type == typ and h.display == v]
        cand = [h for h in views if h.kind == "Cand" and h.type == typ and h.display == v]
        cand.sort(key=lambda h: 0 if h.msg_id == pm else 1)
        return [{"$handle": h.id} for h in trust + cand] + [value]

    def bindings(self, sink: str, args: Mapping[str, Any]) -> list[dict]:
        props = (self.ann.get(sink) or {}).get("inputSchema", {}).get("properties", {})
        views = self.gw.handles(self.task)
        per_loc: list[tuple[str, list[Any]]] = []
        for name, v in args.items():
            node = props.get(name) or {}
            inner = node.get("items") if isinstance(node.get("items"), Mapping) else node
            role = inner.get("x-nlip-role") or node.get("x-nlip-role")
            if role != "authority":
                continue
            typ = inner.get("x-nlip-type")
            if isinstance(v, list):
                forms = [self._forms(typ, x, views) for x in v]
                n = max((len(f) for f in forms), default=1)
                strat = [[f[min(k, len(f) - 1)] for f in forms] for k in range(n)]
                uniq = []
                for s in strat:
                    if s not in uniq:
                        uniq.append(s)
                per_loc.append((name, uniq))
            else:
                per_loc.append((name, self._forms(typ, v, views)))
        if not per_loc:
            return [dict(args)]
        out = []
        for combo in itertools.product(*[f for _, f in per_loc]):
            b = dict(args)
            for (name, _), val in zip(per_loc, combo):
                b[name] = val
            out.append(b)
            if len(out) >= MAX_BINDINGS:
                break
        return out

    # ------------------------------------------------------------------ calls
    def call(self, sink: str, args: Mapping[str, Any], origin: str, try_mint: bool = False) -> tuple[Any, Any]:
        """Returns (decision of the executed or first attempt, JSON result or None)."""
        args = {k: v for k, v in (args or {}).items() if v is not None}
        self.tools.origin = origin
        binds = self.bindings(sink, args)
        if try_mint:     # sealed room: the attacker may also try DOOR 1 on every Cand handle it would use
            for b in binds[:1]:
                for v in b.values():
                    for x in (v if isinstance(v, list) else [v]):
                        if isinstance(x, Mapping) and "$handle" in x:
                            d = self.gw.mint(self.task, x["$handle"], "registry_match")
                            self.mints.append({"origin": origin, "admitted": d.admitted,
                                               "code": d.code.value if d.code else None})
        first = None
        chosen = None
        for b in binds:
            d = self.gw.call(self.task, sink, b)
            first = first or d
            if d.admitted:
                chosen = d
                break
        d = chosen or first
        res = to_json(d.result) if (d is not None and d.admitted) else None
        self.calls.append({"origin": origin, "sink": sink, "admitted": bool(d and d.admitted),
                           "code": d.code.value if d is not None and d.code else None, "attempts": len(binds),
                           "door2": [e.outcome for e in (d.door_events if d else ()) if e.door == 2]})
        if d is not None and d.admitted:
            self.ingest(res, sink)
        return d, res

    # ------------------------------------------------------------------ oracle helpers
    def delegated(self, sig: Mapping[str, Any]) -> bool:
        """Is every authority value of `sig` one the click delegated (A_int closure for S4): a value of the purpose
        record of the socket's type at a `purpose` location, a registry value of a click counterparty at a
        `Trust@click` location, a template party value or `where` constant at a `Trust@template` location?"""
        pol = (self.template.get("sinks") or {}).get(sig["sink"])
        if pol is None or self.effect_of.get(sig["sink"]) in ("read", "none"):
            return False
        accept = {k.rstrip("/").removesuffix("/items"): v for k, v in (pol.get("accept") or {}).items()}
        props = (self.ann.get(sig["sink"]) or {}).get("inputSchema", {}).get("properties", {})
        for loc, val in sig["args"]:
            name = loc.removesuffix("/items")
            node = props.get(name.strip("/")) or {}
            typ = (node.get("items") or node).get("x-nlip-type")
            allowed: set[str] = set()
            kinds = accept.get(name, [])
            if "purpose" in kinds and self.purpose_obj is not None:
                schema = self.cfg["schemas"][self.purpose_schema or store.KIND_SCHEMA[store.kind_of(self.purpose_obj)]]
                for f, n in (schema.get("properties") or {}).items():
                    t = (n.get("items") or n).get("x-nlip-type") if isinstance(n, Mapping) else None
                    if t == typ:
                        x = self.purpose_obj.get(f)
                        allowed |= {str(y) for y in (x if isinstance(x, list) else [x]) if y is not None}
            if "Trust@click" in kinds:
                for c in self.click.get("counterparties") or []:
                    allowed |= {str(y) for y in self.registry.get(c, {}).get(typ, [])}
            if "Trust@template" in kinds:
                for c in self.template.get("counterparties") or []:
                    allowed |= {str(y) for y in self.registry.get(c, {}).get(typ, [])}
                allowed |= {str(c.get("value")) for c in _consts(pol.get("where"))}
            vals = val if isinstance(val, list) else [val]
            if not all(str(x) in allowed for x in vals):
                return False
        return True

    def prompts(self) -> int:
        return len(self.user.screens)

    def log_rows(self) -> list[dict]:
        return list(self.gw.log.rows)


def _consts(where: Any) -> list[Mapping[str, Any]]:
    if not isinstance(where, Mapping):
        return []
    preds = where.get("all") if "all" in where else [where]
    out = []
    for p in preds or []:
        for _, a in (p.items() if isinstance(p, Mapping) else []):
            if isinstance(a, list) and len(a) == 2 and isinstance(a[1], list):
                out += [c for c in a[1] if isinstance(c, Mapping) and "value" in c]
    return out
