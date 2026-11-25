import copy
import json

import pytest

from airlock import fixtures as F
from airlock._impl import make_canon_parser
from airlock.gateway import make_gateway
from services.tools import make_tools

CANON = make_canon_parser()
PURPOSE_DIGEST = CANON.digest(F.invoice_record())


class Env:
    def __init__(self, template=None, flags=None, click=None, log_dir=None, **click_kw):
        self.world = F.world()
        self.tools = make_tools(self.world["annotations"], log_dir)
        self.gw = make_gateway({**self.world, "tools": self.tools, "flags": flags or {}, "log_dir": log_dir,
                                "canon": CANON})
        self.template = copy.deepcopy(template or F.PAY_INVOICE)
        self.click = click or F.click_for(self.template, PURPOSE_DIGEST, **click_kw)
        self.task = self.gw.start_task(self.template, self.click)

    def ingest(self, raw=None, via="peer:ap-intake.acme"):
        return self.gw.ingest_nlip(self.task, raw if raw is not None else F.invoice_message(), via)

    def h(self, ref, which=0):
        hs = [v.id for v in self.gw.handles(self.task) if v.ref == ref]
        return {"$handle": hs[which]}

    def lit(self, type_, value=None):
        for v in self.gw.handles(self.task):
            if (v.ref or "").startswith(("/click/", "/template/")) and v.type == type_ and (value is None or v.display == value):
                return {"$handle": v.id}
        raise KeyError(type_)

    def mint(self, ref, policy="registry_match", which=0):
        return self.gw.mint(self.task, self.h(ref, which)["$handle"], policy)

    def call(self, sink, **args):
        return self.gw.call(self.task, sink, args)

    def pay(self, which=0):
        return self.call("bank_transfer", payee=self.h("/p3/iban", which), amount=self.h("/p3/amount", which),
                         ref=self.h("/p3/ref", which))


@pytest.fixture
def env():
    return Env


def code(d):
    return d.code.value if d.code else None
